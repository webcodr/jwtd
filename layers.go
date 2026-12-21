package main

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// tokenKeys holds the two key arguments. decrypt (--key / JWTD_KEY) decrypts
// every JWE layer. verify (--verify-key / JWTD_VERIFY_KEY) verifies every JWS
// layer; without it, decrypt is offered for verification as well, which is the
// single-key behaviour jwtd had before the two were separated.
//
// files is shared by every load of one run, so each key file is read once; the
// CLI builds its keys with newTokenKeys, which sets it.
type tokenKeys struct {
	decrypt string
	verify  string
	files   *keyFiles
}

func newTokenKeys(decrypt, verify string) tokenKeys {
	return tokenKeys{decrypt: decrypt, verify: verify, files: &keyFiles{}}
}

// verification reports the key a JWS layer is verified with and whether the
// user named it explicitly. An explicit key is never skipped: a nested JWS it
// cannot be used on is an error, not a keyless retry.
func (k tokenKeys) verification() (keyStr string, explicit bool) {
	if k.verify != "" {
		return k.verify, true
	}
	return k.decrypt, false
}

// verdict is the outcome of a signature check that ran.
type verdict struct {
	valid  bool
	reason string
}

// tokenLayer is one layer of an opened token: a JWS, an SD-JWT, or a JWE with
// its plaintext and, when that plaintext is itself a token, the layer it opened
// into. Exactly one of jws, sdjwt, and jwe is set.
//
// Every decryption and every verification happens while opening, before any
// output is written, so the human, --json, and extraction renderers share one
// implementation of the key rules and can make fail-closed decisions (a
// verification key that met no signature, claims that cannot be reached) up
// front.
type tokenLayer struct {
	jws     *parsedJWT
	sdjwt   *parsedSDJWT
	jsonJWS *parsedJSONJWS
	// sig is nil when no verification ran: no key was given, or, in fallback
	// mode on a nested JWS, the decryption key could not be used for it.
	sig *verdict
	// sigSkipped records why, in that second case, so every mode can say on
	// stderr that a nested signature went unverified although a key was given.
	sigSkipped string

	jweToken  string
	jwe       *jose.JSONWebEncryption
	jweJSON   *jweJSONSerialization // non-nil for Flattened/General JWE JSON Serialization
	header    map[string]any        // the JWE protected header
	plaintext []byte
	decrypted bool

	nested *tokenLayer
}

// openToken parses a compact or JSON Serialization token and opens it as the
// outermost layer.
func openToken(token string, keys tokenKeys) (*tokenLayer, error) {
	if isJSONSerialization(token) {
		jws, jwe, jweHeader, jweMeta, err := parseJSONSerialization(token)
		if err != nil {
			return nil, err
		}
		if jws != nil {
			return openJSONJWS(jws, keys, false)
		}
		return openJSONJWE(token, jwe, jweHeader, jweMeta, keys, false)
	}
	if isSDJWT(token) {
		sd, err := parseSDJWT(token)
		if err != nil {
			return nil, err
		}
		return openSDJWT(sd, keys, false)
	}
	if isJWE(token) {
		jwe, header, err := parseJWE(token)
		if err != nil {
			return nil, err
		}
		return openJWE(token, jwe, header, keys, false)
	}
	p, err := parseUnverifiedJWT(token)
	if err != nil {
		if rawP, ok := parseRawCompactJWS(token); ok {
			p = rawP
		} else {
			return nil, err
		}
	}
	return openJWT(p, keys, false)
}

// openJSONJWS verifies each signature entry in a Flattened or General JWS JSON
// Serialization envelope when a verification key applies.
func openJSONJWS(jws *parsedJSONJWS, keys tokenKeys, nested bool) (*tokenLayer, error) {
	l := &tokenLayer{jsonJWS: jws}
	keyStr, explicit := keys.verification()
	if keyStr == "" {
		return l, nil
	}

	// A non-string kid fails the token wherever it sits, before anything is
	// verified, exactly as it does for a single JWS: it must not be able to
	// become one entry's verdict while another entry decides the outcome.
	for i := range jws.signatures {
		if _, err := headerKID(jws.signatures[i].header); err != nil {
			return nil, fmt.Errorf("signature verification: signature [%d]: %w", i, err)
		}
	}

	// In a General JWS each entry may be from a different signer, so an entry
	// the key does not apply to — no entry of a JWK Set matches it, or the key
	// type cannot verify its alg — is left unchecked rather than INVALID: one
	// party's key must be able to verify that party's signature. The payload
	// is shared by every entry, so an unchecked entry cannot vouch for
	// anything. A key that could not be loaded at all is an error, not a skip;
	// a key that applies and does not verify is still INVALID; and a token on
	// which no entry could be checked still fails below.
	label := "signature verification"
	if nested {
		label = "nested JWS signature verification"
	}
	multi := len(jws.signatures) > 1
	var firstErr error
	checked := false
	for i := range jws.signatures {
		s := &jws.signatures[i]
		kid, _ := headerKID(s.header)
		alg := s.method.Alg()
		key, err := loadKeyForToken(keys.files, keyStr, keySelector{kid: kid, use: "sig", alg: alg})
		if err != nil && !errors.Is(err, errKIDNotFound) && (!nested || explicit) {
			// The key itself is unusable. That says nothing about whether it
			// applies to this entry, so it must not pass as a skip.
			return nil, fmt.Errorf("%s: error loading key: %w", label, err)
		}
		if err == nil && multi && !slices.Contains(validMethodsForKey(publicKeyForVerification(key)), alg) {
			err = fmt.Errorf("the key cannot verify %s signatures", alg)
		} else if err != nil {
			err = fmt.Errorf("error loading key: %w", err)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			s.skipped = err.Error()
			continue
		}
		checked = true
		valid, reason := verifySigningInput(alg, s.method, s.protectedB64+"."+jws.payloadB64, s.signature, key)
		s.sig = &verdict{valid: valid}
		if !valid {
			s.sig.reason = reason.Error()
		}
	}

	if !checked {
		// Nothing was checked: the hard error (or nested fallback skip)
		// applies to the token as a whole, not entry by entry.
		for i := range jws.signatures {
			jws.signatures[i].skipped = ""
		}
		switch {
		case !nested || explicit:
			return nil, fmt.Errorf("%s: %w", label, firstErr)
		default:
			l.sigSkipped = firstErr.Error()
			return l, nil
		}
	}

	if len(jws.signatures) == 1 {
		l.sig = jws.signatures[0].sig
	}
	return l, nil
}

// openJSONJWE decrypts a Flattened or General JWE JSON Serialization token
// when a decryption key is given, and opens its plaintext when it is a token.
func openJSONJWE(token string, jwe *jose.JSONWebEncryption, header map[string]any, meta *jweJSONSerialization, keys tokenKeys, nested bool) (*tokenLayer, error) {
	l := &tokenLayer{jweToken: token, jwe: jwe, jweJSON: meta, header: header}
	if keys.decrypt == "" {
		return l, nil
	}

	plaintext, idx, err := decryptJSONJWE(jwe, header, meta, keys)
	if err != nil {
		if nested {
			return l, nil
		}
		return nil, err
	}
	meta.decryptedIdx = idx
	l.plaintext = plaintext
	l.decrypted = true

	inner, err := openPlaintext(plaintext, keys)
	if err != nil {
		return nil, err
	}
	l.nested = inner
	return l, nil
}

// openSDJWT verifies an already-parsed SD-JWT's issuer signature when a key
// applies to it, and verifies any attached Key Binding JWT against cnf.jwk
// once the issuer signature itself verified VALID.
func openSDJWT(sd *parsedSDJWT, keys tokenKeys, nested bool) (*tokenLayer, error) {
	l := &tokenLayer{sdjwt: sd}
	keyStr, explicit := keys.verification()
	if keyStr == "" {
		return l, nil
	}

	kid, err := headerKID(sd.issuer.header)
	if err == nil {
		var key any
		key, err = loadKeyForToken(keys.files, keyStr, keySelector{kid: kid, use: "sig", alg: sd.issuer.method.Alg()})
		if err == nil {
			valid, reason := verifyLoadedKeySignature(sd.issuer, key)
			l.sig = &verdict{valid: valid}
			if !valid {
				l.sig.reason = reason.Error()
			} else if sd.kb != nil {
				verifyKeyBindingSignature(sd)
			}
			return l, nil
		}
		err = fmt.Errorf("error loading key: %w", err)
	}

	switch {
	case !nested:
		return nil, fmt.Errorf("signature verification: %w", err)
	case explicit:
		return nil, fmt.Errorf("nested SD-JWT signature verification: %w", err)
	default:
		l.sigSkipped = err.Error()
		return l, nil
	}
}

// openJWT verifies an already-parsed JWS when a key applies to it.
//
// The outermost JWS fails hard on a key it cannot use, as it always has. A
// nested one fails hard only when the key was named explicitly with
// --verify-key; in fallback mode the decryption key is merely offered, and a
// nested token that cannot use it is shown without a verdict, as before.
func openJWT(p *parsedJWT, keys tokenKeys, nested bool) (*tokenLayer, error) {
	l := &tokenLayer{jws: p}
	keyStr, explicit := keys.verification()
	if keyStr == "" {
		return l, nil
	}

	kid, err := headerKID(p.header)
	if err == nil {
		var key any
		key, err = loadKeyForToken(keys.files, keyStr, keySelector{kid: kid, use: "sig", alg: p.method.Alg()})
		if err == nil {
			valid, reason := verifyLoadedKeySignature(p, key)
			l.sig = &verdict{valid: valid}
			if !valid {
				l.sig.reason = reason.Error()
			}
			return l, nil
		}
		err = fmt.Errorf("error loading key: %w", err)
	}

	switch {
	case !nested:
		return nil, fmt.Errorf("signature verification: %w", err)
	case explicit:
		return nil, fmt.Errorf("nested JWT signature verification: %w", err)
	default:
		l.sigSkipped = err.Error()
		return l, nil
	}
}

// openJWE decrypts an already-parsed JWE when a decryption key is given, and
// opens its plaintext when that is a token in turn.
//
// The outermost JWE fails hard on a key it cannot use or a failed decryption,
// as it always has. A nested JWE that cannot be decrypted is shown undecrypted
// instead, which is what the keyless retry used to produce.
func openJWE(token string, jwe *jose.JSONWebEncryption, header map[string]any, keys tokenKeys, nested bool) (*tokenLayer, error) {
	l := &tokenLayer{jweToken: token, jwe: jwe, header: header}
	if keys.decrypt == "" {
		return l, nil
	}

	plaintext, err := decryptJWE(jwe, header, keys)
	if err != nil {
		if nested {
			return l, nil
		}
		return nil, err
	}
	l.plaintext = plaintext
	l.decrypted = true

	inner, err := openPlaintext(plaintext, keys)
	if err != nil {
		return nil, err
	}
	l.nested = inner
	return l, nil
}

// decryptJWE loads the decryption key the header selects and decrypts. It is
// the one place the JWE key-load-and-decrypt sequence lives.
func decryptJWE(jwe *jose.JSONWebEncryption, header map[string]any, keys tokenKeys) ([]byte, error) {
	kid, err := headerKID(header)
	if err != nil {
		return nil, err
	}
	alg, _ := header["alg"].(string)
	key, err := loadKeyForToken(keys.files, keys.decrypt, keySelector{kid: kid, use: "enc", alg: alg})
	if err != nil {
		return nil, fmt.Errorf("loading decryption key: %w", err)
	}
	plaintext, err := jwe.Decrypt(key)
	if err != nil {
		return nil, fmt.Errorf("decrypting JWE: %w", err)
	}
	return plaintext, nil
}

// openPlaintext opens a decrypted payload that is itself a token. A payload
// that is not token-shaped, or does not parse as the token it looks like,
// returns nil and is rendered as JSON or text. Only an explicit verification
// key's failure on a nested JWS is an error.
func openPlaintext(plaintext []byte, keys tokenKeys) (*tokenLayer, error) {
	if isJSONSerializationBytes(plaintext) {
		token := string(bytes.TrimSpace(plaintext))
		if jws, jwe, jweHeader, jweMeta, err := parseJSONSerialization(token); err == nil {
			if jws != nil {
				return openJSONJWS(jws, keys, true)
			}
			return openJSONJWE(token, jwe, jweHeader, jweMeta, keys, true)
		}
	}
	// A compact token is opened only when it is nothing but compact-token
	// characters, once surrounding whitespace is trimmed (a token encrypted
	// with a trailing newline still opens). The top-level token passes through
	// sanitizeToken, but a plaintext does not, and base64 decoding skips CR
	// and LF: a newline inside a segment parsed, and the raw segment — a
	// signature, an SD-JWT part — reached the terminal unescaped.
	candidate := bytes.TrimSpace(plaintext)
	if !isCompactTokenBytes(candidate) {
		return nil, nil
	}
	if isSDJWTBytes(candidate) {
		if sd, err := parseSDJWT(string(candidate)); err == nil {
			return openSDJWT(sd, keys, true)
		}
	}
	if isJWEBytes(candidate) {
		token := string(candidate)
		if jwe, header, err := parseJWE(token); err == nil {
			return openJWE(token, jwe, header, keys, true)
		}
	}
	if isJWTBytes(candidate) {
		token := string(candidate)
		if p, err := parseUnverifiedJWT(token); err == nil {
			return openJWT(p, keys, true)
		}
		if rawP, ok := parseRawCompactJWS(token); ok {
			return openJWT(rawP, keys, true)
		}
	}
	return nil, nil
}

// isCompactTokenBytes reports whether b consists only of the characters a
// compact JWS, JWE, or SD-JWT is made of: the base64url alphabet, '.', and '~'.
func isCompactTokenBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !isBase64URLByte(c) && c != '.' && c != '~' {
			return false
		}
	}
	return true
}

func isBase64URLByte(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

// innermost returns the deepest layer that opened.
func (l *tokenLayer) innermost() *tokenLayer {
	for l.nested != nil {
		l = l.nested
	}
	return l
}

// Reasons claim validation cannot reach a claims set. Each makes the claims
// verdict invalid: a requested check that cannot run must not pass.
const (
	reasonClaimsEncrypted    = "the JWE payload is encrypted; pass --key to decrypt it"
	reasonNestedUndecrypted  = "a nested JWE could not be decrypted"
	reasonPayloadNotClaimSet = "the decrypted payload is not a JSON claims set"
	reasonJWSNotClaimSet     = "the JWS payload is not a JSON claims set"
)

// claimsTarget returns the innermost claims set: a JWS's claims, or a decrypted
// JWE plaintext that is a JSON object (an encrypted, unsigned JWT). When there
// is none it returns nil and the reason.
func (l *tokenLayer) claimsTarget() (jwt.MapClaims, string) {
	in := l.innermost()
	if in.jws != nil {
		if in.jws.claims == nil {
			return nil, reasonJWSNotClaimSet
		}
		return in.jws.claims, ""
	}
	if in.jsonJWS != nil {
		if in.jsonJWS.claims == nil {
			return nil, reasonJWSNotClaimSet
		}
		return in.jsonJWS.claims, ""
	}
	if in.sdjwt != nil {
		if !in.sdjwt.disclosuresValid {
			return nil, "SD-JWT disclosures are invalid: " + in.sdjwt.disclosureError
		}
		return in.sdjwt.reconstructed, ""
	}
	if !in.decrypted {
		if in == l {
			return nil, reasonClaimsEncrypted
		}
		return nil, reasonNestedUndecrypted
	}
	var claims map[string]any
	if err := decodeJSON(in.plaintext, &claims); err != nil || claims == nil {
		return nil, reasonPayloadNotClaimSet
	}
	return jwt.MapClaims(claims), ""
}

// signatureFailure returns the outermost invalid signature verdict, or nil.
func (l *tokenLayer) signatureFailure() *verdict {
	for ; l != nil; l = l.nested {
		if l.sig != nil && !l.sig.valid {
			return l.sig
		}
		if l.jsonJWS != nil {
			for i := range l.jsonJWS.signatures {
				if s := l.jsonJWS.signatures[i].sig; s != nil && !s.valid {
					return s
				}
			}
		}
		if l.sdjwt != nil && l.sdjwt.kb != nil && l.sdjwt.kb.sig != nil && !l.sdjwt.kb.sig.valid {
			return &verdict{reason: "Key Binding JWT: " + l.sdjwt.kb.sig.reason}
		}
	}
	return nil
}

// layerVerdict is this layer's own signature verdict, or nil when none ran. A
// JWS JSON Serialization layer carries one verdict per signature entry and no
// l.sig, so its first invalid entry, else its last valid one, stands for it:
// a renderer that read only l.sig showed nothing for a multi-signature token
// whose failed check still decided the exit code.
func (l *tokenLayer) layerVerdict() *verdict {
	if l.sig != nil {
		return l.sig
	}
	if l.jsonJWS == nil {
		return nil
	}
	var found *verdict
	for i := range l.jsonJWS.signatures {
		if s := l.jsonJWS.signatures[i].sig; s != nil {
			if !s.valid {
				return s
			}
			found = s
		}
	}
	return found
}

// sdjwtBindingFailure returns the outermost SD-JWT disclosure or KB-JWT
// binding failure reason (excluding KB-JWT signature failures, which are
// reported by signatureFailure), or "".
func (l *tokenLayer) sdjwtBindingFailure() string {
	for ; l != nil; l = l.nested {
		if l.sdjwt == nil {
			continue
		}
		if reason := l.sdjwt.bindingFailure(); reason != "" {
			return reason
		}
	}
	return ""
}

// bindingFailure is this SD-JWT's disclosure or Key Binding JWT binding
// failure reason, or "" when everything it carries binds.
func (sd *parsedSDJWT) bindingFailure() string {
	if !sd.disclosuresValid {
		return sd.disclosureError
	}
	if sd.kb != nil {
		if prob := sd.kb.bindingProblem(); prob != "" {
			return "Key Binding JWT: " + prob
		}
	}
	return ""
}

// hasJWS reports whether any opened layer is a JWS (including an SD-JWT's
// issuer-signed JWS).
func (l *tokenLayer) hasJWS() bool {
	for ; l != nil; l = l.nested {
		if l.jws != nil || l.sdjwt != nil || l.jsonJWS != nil {
			return true
		}
	}
	return false
}

// errVerifyKeyUnused is returned when a verification key was given but the
// opened token holds no JWS for it to verify.
var errVerifyKeyUnused = errors.New("--verify-key was given but no JWS signature was reached")
