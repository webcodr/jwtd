package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// errInvalidSDJWT is returned when SD-JWT disclosure binding or Key Binding JWT
// validation fails. Like errInvalidSignature and errInvalidClaims, the verdict
// is rendered directly and printExecutionError does not print a duplicate
// "Error:" line.
var errInvalidSDJWT = errors.New("invalid SD-JWT")

const maxSDJWTDepth = 64

// isSDJWT reports whether token uses RFC 9901 SD-JWT tilde-delimited compact
// serialization. Standard compact JWTs and JWEs contain only base64url
// characters and '.', never '~'.
func isSDJWT(token string) bool {
	return strings.Contains(token, "~")
}

func isSDJWTBytes(b []byte) bool {
	return bytes.IndexByte(b, '~') >= 0
}

type disclosureKind string

const (
	disclosureObject disclosureKind = "object"
	disclosureArray  disclosureKind = "array"
)

// sdDisclosure is one tilde-delimited disclosure from an SD-JWT.
type sdDisclosure struct {
	encoded string
	digest  string
	kind    disclosureKind
	salt    string
	name    string // object property disclosures only
	value   any
	matched bool
	err     string // non-empty when the disclosure itself is malformed
}

// sdKeyBinding is the optional Key Binding JWT attached after the final '~'.
type sdKeyBinding struct {
	jws         *parsedJWT
	sdHashValid bool
	sdHashNote  string // non-empty when sd_hash is missing, wrong type, or mismatched
	problems    []string
	// sig is populated only when the issuer-signed JWT's signature verified
	// VALID against a user-supplied key, so cnf.jwk is issuer-authenticated.
	sig *verdict
}

func (kb *sdKeyBinding) bindingProblem() string {
	if len(kb.problems) > 0 {
		return strings.Join(kb.problems, "; ")
	}
	return ""
}

// parsedSDJWT is a fully parsed RFC 9901 SD-JWT, including its issuer-signed
// JWT, parsed disclosures, reconstructed claims, binding status, and optional
// Key Binding JWT.
type parsedSDJWT struct {
	issuer             *parsedJWT
	hashAlg            string
	disclosures        []sdDisclosure
	disclosuresValid   bool
	disclosureError    string
	reconstructed      jwt.MapClaims // effective claims with disclosed values merged; nil when binding failed
	undisclosedDigests int
	kb                 *sdKeyBinding
	kbHashInput        string // "<issuer-jwt>~<d1>~...~" for KB-JWT sd_hash verification
	// matchingComplete is false when reconstruction did not visit the whole
	// payload (it stopped on an error, or the hash algorithm is unsupported),
	// so a disclosure that is not matched may simply not have been reached.
	matchingComplete bool
}

func sdHashFunc(alg string) (func() hash.Hash, crypto.Hash, bool) {
	switch alg {
	case "sha-256":
		return sha256.New, crypto.SHA256, true
	case "sha-384":
		return sha512.New384, crypto.SHA384, true
	case "sha-512":
		return sha512.New, crypto.SHA512, true
	default:
		return nil, 0, false
	}
}

func computeSDDigest(newHash func() hash.Hash, asciiInput string) string {
	h := newHash()
	_, _ = h.Write([]byte(asciiInput))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// parseSDJWT parses a tilde-delimited RFC 9901 SD-JWT (with optional KB-JWT),
// parses every disclosure, resolves all `_sd` and `{"...": ...}` bindings
// recursively, and checks the KB-JWT's structural claims and `sd_hash`.
//
// Structural parse errors (malformed issuer JWT, empty disclosure between "~~",
// malformed KB-JWT) return a hard error. Disclosure binding failures and KB-JWT
// validation problems are recorded on the returned struct so the caller can
// render the token and still fail closed.
func parseSDJWT(tokenStr string) (*parsedSDJWT, error) {
	parts := strings.Split(tokenStr, "~")
	if len(parts) < 2 {
		return nil, errors.New("parsing SD-JWT: expected tilde-separated segments")
	}

	issuer, err := parseUnverifiedJWT(parts[0])
	if err != nil {
		return nil, fmt.Errorf("parsing SD-JWT issuer JWT: %w", err)
	}

	rawDisclosures := parts[1 : len(parts)-1]
	for i, raw := range rawDisclosures {
		if raw == "" {
			return nil, fmt.Errorf("parsing SD-JWT: disclosure %d is empty", i)
		}
	}

	kbRaw := parts[len(parts)-1]
	var kbJWS *parsedJWT
	if kbRaw != "" {
		kbJWS, err = parseUnverifiedJWT(kbRaw)
		if err != nil {
			return nil, fmt.Errorf("parsing SD-JWT Key Binding JWT: %w", err)
		}
	}

	// Determine _sd_alg (defaults to "sha-256" per RFC 9901 §4.1.1).
	hashAlg := "sha-256"
	var algErr string
	if rawAlg, present := issuer.claims["_sd_alg"]; present {
		s, ok := rawAlg.(string)
		if !ok || s == "" {
			algErr = `_sd_alg must be a non-empty string`
			hashAlg = ""
		} else {
			hashAlg = s
		}
	}

	newHash, _, hashOK := sdHashFunc(hashAlg)
	if algErr == "" && !hashOK {
		algErr = fmt.Sprintf("unsupported _sd_alg %q (supported: sha-256, sha-384, sha-512)", hashAlg)
	}

	// Parse each disclosure.
	disclosures := make([]sdDisclosure, len(rawDisclosures))
	byDigest := make(map[string]int, len(rawDisclosures))
	var bindingErrors []string
	if algErr != "" {
		bindingErrors = append(bindingErrors, algErr)
	}

	for i, raw := range rawDisclosures {
		d := parseDisclosure(raw, newHash)
		if d.err != "" {
			bindingErrors = append(bindingErrors, fmt.Sprintf("disclosure [%d]: %s", i, d.err))
		} else if d.digest != "" {
			if prev, dup := byDigest[d.digest]; dup {
				d.err = fmt.Sprintf("duplicate disclosure (same digest as [%d])", prev)
				bindingErrors = append(bindingErrors, fmt.Sprintf("disclosure [%d]: %s", i, d.err))
			} else {
				byDigest[d.digest] = i
			}
		}
		disclosures[i] = d
	}

	sd := &parsedSDJWT{
		issuer:      issuer,
		hashAlg:     hashAlg,
		disclosures: disclosures,
		kbHashInput: tokenStr[:len(tokenStr)-len(kbRaw)],
	}

	// Reconstruct claims if the hash algorithm is usable.
	if hashOK {
		reconstructor := &sdReconstructor{
			disclosures: disclosures,
			byDigest:    byDigest,
			seenDigests: make(map[string]struct{}),
		}
		reconstructed, rerr := reconstructor.resolveObject(map[string]any(issuer.claims), true, 0)
		sd.undisclosedDigests = reconstructor.undisclosed
		if rerr != nil {
			bindingErrors = append(bindingErrors, rerr.Error())
		}
		// After an aborted reconstruction an unmatched disclosure may only be
		// unvisited; the abort is the error, not a list of false "unreferenced".
		sd.matchingComplete = rerr == nil
		for i, d := range disclosures {
			if sd.matchingComplete && d.err == "" && !d.matched {
				bindingErrors = append(bindingErrors, fmt.Sprintf("disclosure [%d] (%s) was not referenced by any digest in the payload", i, disclosureLabel(d)))
			}
		}
		if len(bindingErrors) == 0 {
			sd.disclosuresValid = true
			sd.reconstructed = jwt.MapClaims(reconstructed)
		} else {
			sd.disclosuresValid = false
			sd.disclosureError = strings.Join(bindingErrors, "; ")
		}
	} else {
		sd.disclosuresValid = false
		sd.disclosureError = strings.Join(bindingErrors, "; ")
	}

	if kbJWS != nil {
		sd.kb = evaluateKeyBinding(kbJWS, sd.kbHashInput, newHash, algErr)
	}

	return sd, nil
}

func disclosureLabel(d sdDisclosure) string {
	if d.kind == disclosureObject {
		return fmt.Sprintf("claim %q", d.name)
	}
	return "array element"
}

func parseDisclosure(raw string, newHash func() hash.Hash) sdDisclosure {
	d := sdDisclosure{encoded: raw}
	if strings.ContainsAny(raw, "\r\n") {
		d.err = "contains line breaks"
		return d
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		d.err = fmt.Sprintf("invalid base64url: %v", err)
		return d
	}
	var arr []any
	if err := decodeJSON(decoded, &arr); err != nil {
		d.err = fmt.Sprintf("expected JSON array: %v", err)
		return d
	}
	if arr == nil {
		d.err = "expected JSON array, got null"
		return d
	}

	switch len(arr) {
	case 2:
		salt, ok := arr[0].(string)
		if !ok {
			d.err = "salt must be a string"
			return d
		}
		d.kind = disclosureArray
		d.salt = salt
		d.value = arr[1]
	case 3:
		salt, ok := arr[0].(string)
		if !ok {
			d.err = "salt must be a string"
			return d
		}
		name, ok := arr[1].(string)
		if !ok {
			d.err = "claim name must be a string"
			return d
		}
		if name == "_sd" || name == "..." {
			d.err = fmt.Sprintf("disclosed claim name %q is reserved", name)
			return d
		}
		d.kind = disclosureObject
		d.salt = salt
		d.name = name
		d.value = arr[2]
	default:
		d.err = fmt.Sprintf("expected 2 or 3 elements, got %d", len(arr))
		return d
	}

	if newHash != nil {
		d.digest = computeSDDigest(newHash, raw)
	}
	return d
}

type sdReconstructor struct {
	disclosures []sdDisclosure
	byDigest    map[string]int
	seenDigests map[string]struct{}
	undisclosed int
}

func (r *sdReconstructor) resolveValue(v any, depth int) (any, error) {
	if depth > maxSDJWTDepth {
		return nil, fmt.Errorf("disclosure nesting exceeds maximum depth (%d)", maxSDJWTDepth)
	}
	switch val := v.(type) {
	case map[string]any:
		return r.resolveObject(val, false, depth+1)
	case []any:
		return r.resolveArray(val, depth+1)
	default:
		return v, nil
	}
}

func (r *sdReconstructor) resolveObject(obj map[string]any, topLevel bool, depth int) (map[string]any, error) {
	if depth > maxSDJWTDepth {
		return nil, fmt.Errorf("disclosure nesting exceeds maximum depth (%d)", maxSDJWTDepth)
	}

	out := make(map[string]any, len(obj))
	keys := slices.Sorted(maps.Keys(obj))
	for _, k := range keys {
		if k == "_sd" || (topLevel && k == "_sd_alg") {
			continue
		}
		resolved, err := r.resolveValue(obj[k], depth)
		if err != nil {
			return nil, err
		}
		out[k] = resolved
	}

	rawSD, hasSD := obj["_sd"]
	if !hasSD {
		return out, nil
	}

	sdSlice, ok := rawSD.([]any)
	if !ok {
		return nil, errors.New(`"_sd" must be an array of strings`)
	}

	for _, item := range sdSlice {
		digest, ok := item.(string)
		if !ok {
			return nil, errors.New(`"_sd" entries must be strings`)
		}
		if _, dup := r.seenDigests[digest]; dup {
			return nil, fmt.Errorf("duplicate digest %q in payload", digest)
		}
		r.seenDigests[digest] = struct{}{}

		idx, found := r.byDigest[digest]
		if !found {
			r.undisclosed++
			continue
		}

		d := &r.disclosures[idx]
		if d.kind != disclosureObject {
			return nil, fmt.Errorf("disclosure [%d] is an array element disclosure but was referenced from _sd", idx)
		}
		if d.matched {
			return nil, fmt.Errorf("disclosure [%d] referenced more than once", idx)
		}
		if topLevel && d.name == "_sd_alg" {
			return nil, errors.New(`disclosed claim name "_sd_alg" is reserved at top level`)
		}
		if _, exists := out[d.name]; exists {
			return nil, fmt.Errorf("disclosed claim %q conflicts with an existing claim", d.name)
		}
		d.matched = true

		resolved, err := r.resolveValue(d.value, depth+1)
		if err != nil {
			return nil, err
		}
		out[d.name] = resolved
	}

	return out, nil
}

func (r *sdReconstructor) resolveArray(arr []any, depth int) ([]any, error) {
	if depth > maxSDJWTDepth {
		return nil, fmt.Errorf("disclosure nesting exceeds maximum depth (%d)", maxSDJWTDepth)
	}

	out := make([]any, 0, len(arr))
	for _, elem := range arr {
		if m, ok := elem.(map[string]any); ok {
			if rawDigest, hasDots := m["..."]; hasDots {
				if len(m) != 1 {
					return nil, errors.New(`array disclosure placeholder "..." object must not contain other keys`)
				}
				digest, ok := rawDigest.(string)
				if !ok {
					return nil, errors.New(`array disclosure placeholder "..." must be a string`)
				}
				if _, dup := r.seenDigests[digest]; dup {
					return nil, fmt.Errorf("duplicate digest %q in payload", digest)
				}
				r.seenDigests[digest] = struct{}{}

				idx, found := r.byDigest[digest]
				if !found {
					r.undisclosed++
					continue
				}

				d := &r.disclosures[idx]
				if d.kind != disclosureArray {
					return nil, fmt.Errorf("disclosure [%d] is an object property disclosure but was referenced from an array", idx)
				}
				if d.matched {
					return nil, fmt.Errorf("disclosure [%d] referenced more than once", idx)
				}
				d.matched = true

				resolved, err := r.resolveValue(d.value, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, resolved)
				continue
			}
		}

		resolved, err := r.resolveValue(elem, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, resolved)
	}

	return out, nil
}

// evaluateKeyBinding checks RFC 9901 §4.3 structural requirements and sd_hash
// on an attached Key Binding JWT. Signature verification happens separately
// once the issuer JWT's own signature has been verified against a user key.
func evaluateKeyBinding(kbJWS *parsedJWT, kbHashInput string, newHash func() hash.Hash, algErr string) *sdKeyBinding {
	kb := &sdKeyBinding{jws: kbJWS}

	typ, _ := kbJWS.header["typ"].(string)
	if typ != "kb+jwt" {
		kb.problems = append(kb.problems, fmt.Sprintf(`typ header must be "kb+jwt" (got %q)`, typ))
	}

	// RFC 9901 §4.3: the holder signs with the private key of cnf.jwk, so a
	// Key Binding JWT is never unsigned or MAC'd. Checked here rather than left
	// to the signature check, which runs only when the issuer was verified.
	if alg := kbJWS.method.Alg(); alg == "none" || strings.HasPrefix(alg, "HS") {
		kb.problems = append(kb.problems, fmt.Sprintf("alg %q is not allowed: a Key Binding JWT must be signed with an asymmetric algorithm", alg))
	}

	for _, req := range []string{"iat", "aud", "nonce"} {
		v, ok := kbJWS.claims[req]
		if !ok {
			kb.problems = append(kb.problems, fmt.Sprintf("missing required claim %q", req))
			continue
		}
		if prob := keyBindingClaimProblem(req, v); prob != "" {
			kb.problems = append(kb.problems, prob)
		}
	}

	rawSDHash, hasSDHash := kbJWS.claims["sd_hash"]
	if !hasSDHash {
		kb.sdHashNote = `missing required "sd_hash" claim`
		kb.problems = append(kb.problems, kb.sdHashNote)
		return kb
	}
	sdHashStr, ok := rawSDHash.(string)
	if !ok || sdHashStr == "" {
		kb.sdHashNote = `"sd_hash" must be a non-empty string`
		kb.problems = append(kb.problems, kb.sdHashNote)
		return kb
	}
	if newHash == nil {
		kb.sdHashNote = fmt.Sprintf("could not check sd_hash (%s)", algErr)
		kb.problems = append(kb.problems, kb.sdHashNote)
		return kb
	}

	expected := computeSDDigest(newHash, kbHashInput)
	if subtle.ConstantTimeCompare([]byte(sdHashStr), []byte(expected)) == 1 {
		kb.sdHashValid = true
	} else {
		kb.sdHashNote = "does not match the SD-JWT"
		kb.problems = append(kb.problems, "sd_hash does not match the SD-JWT")
	}
	return kb
}

// verifyKeyBindingSignature verifies the attached KB-JWT against the issuer's
// cnf.jwk public key. It MUST only be called after the issuer-signed JWT's
// signature has verified VALID against a user-supplied key, so cnf.jwk is
// authenticated by the issuer.
// keyBindingClaimProblem checks the type of a required Key Binding JWT claim
// (RFC 9901 §4.3): iat is a representable NumericDate, and aud and nonce are
// non-empty strings. Presence alone let "iat": null or "nonce": 123 bind.
func keyBindingClaimProblem(name string, v any) string {
	if name == "iat" {
		if n, ok := v.(json.Number); ok {
			if _, ok := claimTime(n.String()); ok {
				return ""
			}
		}
		return `claim "iat" must be a NumericDate`
	}
	if s, ok := v.(string); !ok || s == "" {
		return fmt.Sprintf("claim %q must be a non-empty string", name)
	}
	return ""
}

func verifyKeyBindingSignature(sd *parsedSDJWT) {
	if sd.kb == nil {
		return
	}
	// Check cnf in reconstructed claims if available, falling back to raw issuer claims.
	claims := sd.reconstructed
	if claims == nil {
		claims = sd.issuer.claims
	}
	pubKey, err := extractCNFPublicKey(claims, sd.kb.jws.method.Alg())
	if err != nil {
		sd.kb.sig = &verdict{valid: false, reason: err.Error()}
		return
	}
	valid, reason := verifyLoadedKeySignature(sd.kb.jws, pubKey)
	sd.kb.sig = &verdict{valid: valid}
	if !valid {
		sd.kb.sig.reason = reason.Error()
	}
}

func extractCNFPublicKey(claims jwt.MapClaims, kbAlg string) (any, error) {
	rawCNF, ok := claims["cnf"]
	if !ok {
		return nil, errors.New(`issuer JWT is missing "cnf" claim for Key Binding verification`)
	}
	cnfMap, ok := rawCNF.(map[string]any)
	if !ok {
		return nil, errors.New(`issuer JWT "cnf" claim must be a JSON object`)
	}
	rawJWK, ok := cnfMap["jwk"]
	if !ok {
		return nil, errors.New(`issuer JWT "cnf" claim is missing "jwk"`)
	}
	jwkMap, ok := rawJWK.(map[string]any)
	if !ok {
		return nil, errors.New(`issuer JWT "cnf.jwk" must be a JSON object`)
	}
	jwkBytes, err := json.Marshal(jwkMap)
	if err != nil {
		return nil, fmt.Errorf("marshaling cnf.jwk: %w", err)
	}
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(jwkBytes); err != nil || jwk.Key == nil {
		return nil, errors.New(`issuer JWT "cnf.jwk" is not a valid JWK`)
	}
	// Only asymmetric public keys are permitted in cnf.jwk; never allow a
	// symmetric ("oct") JWK or private key material to act as a holder binding key.
	if _, isSym := jwk.Key.([]byte); isSym || !jwk.IsPublic() {
		return nil, errors.New(`issuer JWT "cnf.jwk" must be an asymmetric public key`)
	}
	if !jwk.Valid() {
		return nil, errors.New(`issuer JWT "cnf.jwk" is not a valid JWK`)
	}
	// The issuer may constrain the holder key; honour it as a JWK Set entry's
	// "use" and "alg" are honoured when selecting a --key.
	if jwk.Use != "" && jwk.Use != "sig" {
		return nil, errors.New(`issuer JWT "cnf.jwk" is not a signing key ("use" is not "sig")`)
	}
	if jwk.Algorithm != "" && jwk.Algorithm != kbAlg {
		return nil, errors.New(`issuer JWT "cnf.jwk" is restricted to a different algorithm than the Key Binding JWT uses`)
	}
	return jwk.Key, nil
}

// --- Human Renderer ----------------------------------------------------------

func renderSDJWTHuman(w io.Writer, f *jsonFormatter, l *tokenLayer) error {
	sd := l.sdjwt
	p := sd.issuer

	if err := printSection(w, f, "Header", p.header); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if err := printCertificates(w, summarizeX5C(p.header)); err != nil {
		return err
	}

	// Render the resolved payload when disclosures bound cleanly, or the raw
	// issuer payload otherwise so the user can still inspect the token.
	payloadLabel := "Payload"
	payloadSrc := sd.reconstructed
	if payloadSrc == nil {
		payloadLabel = "Payload (unverified disclosures)"
		payloadSrc = p.claims
	}
	display := maps.Clone(payloadSrc)
	formatTimestamps(display)
	if err := printSection(w, f, payloadLabel, map[string]any(display)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if err := printDisclosures(w, sd); err != nil {
		return err
	}

	if err := printSignature(w, p.parts[2]); err != nil {
		return err
	}

	var sigErr error
	if l.sig != nil {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := printVerdict(w, "Signature", l.sig.valid, l.sig.reason); err != nil {
			return err
		}
		if !l.sig.valid {
			sigErr = fmt.Errorf("%w: %s", errInvalidSignature, l.sig.reason)
		}
	}

	var sdErr error
	if !sd.disclosuresValid {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := printVerdict(w, "Disclosures", false, escapeCertText(sd.disclosureError)); err != nil {
			return err
		}
		sdErr = fmt.Errorf("%w: %s", errInvalidSDJWT, sd.disclosureError)
	}

	if sd.kb != nil {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := printKeyBindingHuman(w, f, sd.kb); err != nil {
			return err
		}
		if prob := sd.kb.bindingProblem(); prob != "" && sdErr == nil {
			sdErr = fmt.Errorf("%w: Key Binding JWT: %s", errInvalidSDJWT, prob)
		}
		if sd.kb.sig != nil && !sd.kb.sig.valid && sigErr == nil {
			sigErr = fmt.Errorf("%w: Key Binding signature: %s", errInvalidSignature, sd.kb.sig.reason)
		}
	}

	if sigErr != nil {
		return sigErr
	}
	return sdErr
}

func printDisclosures(w io.Writer, sd *parsedSDJWT) error {
	if err := labelStyle.fprintln(w, "Disclosures"); err != nil {
		return err
	}
	if len(sd.disclosures) == 0 {
		if err := dimStyle.fprintln(w, "  (none)"); err != nil {
			return err
		}
	}
	kc := keyStyle.wrap()
	dc := dimStyle.wrap()
	ic := invalidStyle.wrap()

	for i, d := range sd.disclosures {
		if d.err != "" {
			if _, err := fmt.Fprintf(w, "  %s[%d]%s %s%s%s\n",
				kc.prefix, i, kc.suffix,
				ic.prefix, escapeCertText(d.err), ic.suffix,
			); err != nil {
				return err
			}
			continue
		}
		status := ""
		switch {
		case d.matched:
		case sd.matchingComplete:
			status = " " + ic.prefix + "(unmatched)" + ic.suffix
		default:
			status = " " + dimStyle.wrap().prefix + "(not checked)" + dimStyle.wrap().suffix
		}
		valText := formatDiffJSONValue(d.value)
		if d.kind == disclosureObject {
			if _, err := fmt.Fprintf(w, "  %s[%d]%s %s%s%s: %s%s\n",
				kc.prefix, i, kc.suffix,
				kc.prefix, formatDiffKey(d.name), kc.suffix,
				valText,
				status,
			); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "  %s[%d]%s %s[array]%s %s%s\n",
				kc.prefix, i, kc.suffix,
				dc.prefix, dc.suffix,
				valText,
				status,
			); err != nil {
				return err
			}
		}
	}
	if sd.undisclosedDigests > 0 {
		noun := "digests"
		if sd.undisclosedDigests == 1 {
			noun = "digest"
		}
		if err := dimStyle.fprintf(w, "  (%d undisclosed / decoy %s)\n", sd.undisclosedDigests, noun); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func printKeyBindingHuman(w io.Writer, f *jsonFormatter, kb *sdKeyBinding) error {
	if err := labelStyle.fprintln(w, "Key Binding JWT"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if err := printSection(w, f, "Header", kb.jws.header); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	display := maps.Clone(kb.jws.claims)
	formatTimestamps(display)
	if err := printSection(w, f, "Payload", map[string]any(display)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if err := printSignature(w, kb.jws.parts[2]); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	// Plain text for sd_hash match (both sides come from the token, so without
	// an issuer signature check this shows self-consistency, not trust), red
	// for mismatch or missing/malformed.
	if kb.sdHashValid {
		if _, err := fmt.Fprintln(w, "sd_hash: matches the SD-JWT"); err != nil {
			return err
		}
	} else {
		if err := invalidStyle.fprintln(w, "sd_hash: "+escapeCertText(kb.sdHashNote)); err != nil {
			return err
		}
	}

	if prob := kb.bindingProblem(); prob != "" && (!kb.sdHashValid || len(kb.problems) > 0) {
		if err := printVerdict(w, "Key Binding", false, escapeCertText(prob)); err != nil {
			return err
		}
	}

	if kb.sig != nil {
		if err := printVerdict(w, "Key Binding Signature", kb.sig.valid, kb.sig.reason); err != nil {
			return err
		}
	}
	return nil
}

// --- JSON Renderer -----------------------------------------------------------

type sdDisclosureJSON struct {
	Encoded    string         `json:"encoded"`
	Digest     string         `json:"digest,omitempty"`
	Kind       disclosureKind `json:"kind,omitempty"`
	Salt       string         `json:"salt,omitempty"`
	ClaimName  string         `json:"claimName,omitempty"`
	ClaimValue *any           `json:"claimValue,omitempty"`
	Matched    *bool          `json:"matched,omitempty"` // absent when matching did not complete
	Error      string         `json:"error,omitempty"`
}

type sdKeyBindingJSON struct {
	Header         map[string]any `json:"header"`
	Payload        map[string]any `json:"payload"`
	Signature      string         `json:"signature"`
	SDHashValid    bool           `json:"sdHashValid"`
	SignatureValid *bool          `json:"signatureValid,omitempty"`
	Error          string         `json:"error,omitempty"`
}

type sdjwtJSON struct {
	Header             map[string]any     `json:"header"`
	Certificates       []certJSON         `json:"certificates,omitempty"`
	Payload            map[string]any     `json:"payload"`
	RawPayload         map[string]any     `json:"rawPayload"`
	Signature          string             `json:"signature"`
	SignatureValid     *bool              `json:"signatureValid,omitempty"`
	HashAlgorithm      string             `json:"hashAlgorithm,omitempty"`
	Disclosures        []sdDisclosureJSON `json:"disclosures"`
	DisclosuresValid   bool               `json:"disclosuresValid"`
	DisclosureError    string             `json:"disclosureError,omitempty"`
	UndisclosedDigests int                `json:"undisclosedDigests,omitempty"`
	KeyBinding         *sdKeyBindingJSON  `json:"keyBinding,omitempty"`
	ClaimsValid        *bool              `json:"claimsValid,omitempty"`
}

func buildSDJWTJSON(l *tokenLayer) *sdjwtJSON {
	sd := l.sdjwt
	p := sd.issuer

	payload := map[string]any(sd.reconstructed)
	if payload == nil {
		payload = map[string]any(p.claims)
	}

	discs := make([]sdDisclosureJSON, 0, len(sd.disclosures))
	for _, d := range sd.disclosures {
		entry := sdDisclosureJSON{
			Encoded:   d.encoded,
			Digest:    d.digest,
			Kind:      d.kind,
			Salt:      d.salt,
			ClaimName: d.name,
			Error:     d.err,
		}
		if d.matched || sd.matchingComplete {
			m := d.matched
			entry.Matched = &m
		}
		if d.err == "" {
			v := d.value
			entry.ClaimValue = &v
		}
		discs = append(discs, entry)
	}

	out := &sdjwtJSON{
		Header:             p.header,
		Certificates:       certificatesJSON(p.header),
		Payload:            payload,
		RawPayload:         map[string]any(p.claims),
		Signature:          p.parts[2],
		HashAlgorithm:      sd.hashAlg,
		Disclosures:        discs,
		DisclosuresValid:   sd.disclosuresValid,
		DisclosureError:    sd.disclosureError,
		UndisclosedDigests: sd.undisclosedDigests,
	}
	if l.sig != nil {
		valid := l.sig.valid
		out.SignatureValid = &valid
	}
	if sd.kb != nil {
		kbOut := &sdKeyBindingJSON{
			Header:      sd.kb.jws.header,
			Payload:     map[string]any(sd.kb.jws.claims),
			Signature:   sd.kb.jws.parts[2],
			SDHashValid: sd.kb.sdHashValid,
			Error:       sd.kb.bindingProblem(),
		}
		if sd.kb.sig != nil {
			valid := sd.kb.sig.valid
			kbOut.SignatureValid = &valid
		}
		out.KeyBinding = kbOut
	}
	return out
}
