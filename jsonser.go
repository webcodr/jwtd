package main

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// isJSONSerialization reports whether token looks like a JWS or JWE JSON
// Serialization object (RFC 7515 §7.2 / RFC 7516 §7.2). Compact JWTs, JWEs,
// and SD-JWTs use base64url characters and delimiters and never begin with '{'.
func isJSONSerialization(token string) bool {
	return strings.HasPrefix(strings.TrimSpace(token), "{")
}

func isJSONSerializationBytes(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// jwsJSONSignature is one signature entry in a Flattened or General JWS JSON
// Serialization envelope.
type jwsJSONSignature struct {
	protectedB64 string
	protected    map[string]any // decoded protected header, or nil if absent
	unprotected  map[string]any // unprotected header, or nil if absent
	header       map[string]any // effective JOSE header (protected ∪ unprotected)
	method       jwt.SigningMethod
	sigB64       string
	signature    []byte
	sig          *verdict
	// skipped is why this entry was not checked although a key was given: the
	// key does not apply to it (see openJSONJWS). Only multi-signature tokens
	// have unchecked entries.
	skipped string
}

// parsedJSONJWS is a decoded RFC 7515 §7.2 Flattened or General JWS JSON
// Serialization token. Its payload may be a JSON object claims set, another
// JSON value, or arbitrary non-JSON bytes.
type parsedJSONJWS struct {
	serialization string // "flattened" or "general"
	payloadB64    string
	rawPayload    []byte
	claims        jwt.MapClaims // non-nil when payload is a strict JSON object
	jsonValue     any           // valid when hasJSONValue && claims == nil
	hasJSONValue  bool
	signatures    []jwsJSONSignature
}

// jweJSONRecipient is one recipient entry from a Flattened or General JWE JSON
// Serialization envelope.
type jweJSONRecipient struct {
	header       map[string]any // per-recipient unprotected header
	encryptedKey string         // raw base64url encrypted_key
}

// jweJSONSerialization carries the extra metadata present on RFC 7516 §7.2
// Flattened and General JWE JSON Serialization tokens. Compact JWEs leave
// tokenLayer.jweJSON nil so their output stays byte-identical.
type jweJSONSerialization struct {
	serialization string // "flattened" or "general"
	unprotected   map[string]any
	recipients    []jweJSONRecipient
	iv            string
	ciphertext    string
	tag           string
	aad           string // raw base64url AAD, if present
	aadBytes      []byte // decoded AAD bytes, if present
	decryptedIdx  int    // index of recipient that decrypted, or -1
}

// parseJSONSerialization parses a JWS or JWE JSON Serialization object,
// distinguishing the two by RFC 7516 §9 ("payload" vs "ciphertext"). Exactly
// one of the returned JWS or JWE triples is populated on success.
func parseJSONSerialization(tokenStr string) (
	jws *parsedJSONJWS,
	jwe *jose.JSONWebEncryption,
	jweHeader map[string]any,
	jweMeta *jweJSONSerialization,
	err error,
) {
	var raw map[string]any
	if err := decodeJSON([]byte(tokenStr), &raw); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parsing JSON serialization: %w", err)
	}
	if raw == nil {
		return nil, nil, nil, nil, errors.New("parsing JSON serialization: expected JSON object")
	}

	_, hasPayload := raw["payload"]
	_, hasCiphertext := raw["ciphertext"]
	if hasPayload && hasCiphertext {
		return nil, nil, nil, nil, errors.New(`parsing JSON serialization: object cannot contain both "payload" and "ciphertext"`)
	}
	if hasCiphertext {
		jwe, jweHeader, jweMeta, err = parseJSONJWE(tokenStr, raw)
		return nil, jwe, jweHeader, jweMeta, err
	}
	if hasPayload {
		jws, err = parseJSONJWS(raw)
		return jws, nil, nil, nil, err
	}
	return nil, nil, nil, nil, errors.New(`parsing JSON serialization: expected JWS ("payload") or JWE ("ciphertext")`)
}

// parseJSONJWS strictly decodes a Flattened or General JWS JSON Serialization
// object (RFC 7515 §7.2).
func parseJSONJWS(raw map[string]any) (*parsedJSONJWS, error) {
	payloadB64, ok := raw["payload"].(string)
	if !ok {
		return nil, errors.New(`parsing JWS JSON: "payload" must be a base64url string`)
	}
	rawPayload, err := decodeBase64URLStrict(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("parsing JWS JSON: decoding payload: %w", err)
	}

	_, hasSignatures := raw["signatures"]
	_, hasSignature := raw["signature"]
	if hasSignatures && hasSignature {
		return nil, errors.New(`parsing JWS JSON: cannot contain both "signatures" and "signature"`)
	}
	if !hasSignatures && !hasSignature {
		return nil, errors.New(`parsing JWS JSON: expected "signature" (Flattened) or "signatures" (General)`)
	}
	// In the General form the headers live in each signature entry; top-level
	// ones would be silently ignored, so a General envelope carrying them is a
	// mix of the two forms and is refused (RFC 7515 §7.2.2).
	if hasSignatures {
		for _, member := range []string{"protected", "header"} {
			if _, ok := raw[member]; ok {
				return nil, fmt.Errorf(`parsing JWS JSON: cannot combine "signatures" with top-level %q`, member)
			}
		}
	}

	out := &parsedJSONJWS{
		payloadB64: payloadB64,
		rawPayload: rawPayload,
	}

	// Inspect payload: strict JSON object -> claims set; other strict JSON ->
	// jsonValue; otherwise raw bytes.
	var decoded any
	if err := decodeJSON(rawPayload, &decoded); err == nil {
		if m, ok := decoded.(map[string]any); ok && m != nil {
			out.claims = jwt.MapClaims(m)
		} else {
			out.jsonValue = decoded
			out.hasJSONValue = true
		}
	}

	if hasSignatures {
		out.serialization = "general"
		rawList, ok := raw["signatures"].([]any)
		if !ok || len(rawList) == 0 {
			return nil, errors.New(`parsing JWS JSON: "signatures" must be a non-empty array`)
		}
		out.signatures = make([]jwsJSONSignature, 0, len(rawList))
		for i, item := range rawList {
			entryMap, ok := item.(map[string]any)
			if !ok || entryMap == nil {
				return nil, fmt.Errorf("parsing JWS JSON: signatures[%d] must be a JSON object", i)
			}
			sig, err := parseJWSJSONSignature(entryMap)
			if err != nil {
				return nil, fmt.Errorf("parsing JWS JSON: signatures[%d]: %w", i, err)
			}
			out.signatures = append(out.signatures, sig)
		}
	} else {
		out.serialization = "flattened"
		sig, err := parseJWSJSONSignature(raw)
		if err != nil {
			return nil, fmt.Errorf("parsing JWS JSON: %w", err)
		}
		out.signatures = []jwsJSONSignature{sig}
	}

	return out, nil
}

func parseJWSJSONSignature(entry map[string]any) (jwsJSONSignature, error) {
	var s jwsJSONSignature

	sigB64, ok := entry["signature"].(string)
	if !ok {
		return s, errors.New(`"signature" must be a base64url string`)
	}
	sigBytes, err := decodeBase64URLStrict(sigB64)
	if err != nil {
		return s, fmt.Errorf("decoding signature: %w", err)
	}
	s.sigB64 = sigB64
	s.signature = sigBytes

	if rawProt, present := entry["protected"]; present {
		protB64, ok := rawProt.(string)
		if !ok {
			return s, errors.New(`"protected" must be a base64url string`)
		}
		protBytes, err := decodeBase64URLStrict(protB64)
		if err != nil {
			return s, fmt.Errorf("decoding protected header: %w", err)
		}
		protMap := map[string]any{}
		if err := decodeJSON(protBytes, &protMap); err != nil {
			return s, fmt.Errorf("parsing protected header: %w", err)
		}
		if protMap == nil {
			return s, errors.New("parsing protected header: expected JSON object")
		}
		s.protectedB64 = protB64
		s.protected = protMap
	}

	if rawUnprot, present := entry["header"]; present {
		unprotMap, ok := rawUnprot.(map[string]any)
		if !ok || unprotMap == nil {
			return s, errors.New(`"header" must be a JSON object`)
		}
		s.unprotected = unprotMap
	}

	if s.protected == nil && s.unprotected == nil {
		return s, errors.New(`signature entry must contain "protected" and/or "header"`)
	}

	merged, err := mergeDisjointHeaders(s.protected, s.unprotected)
	if err != nil {
		return s, err
	}
	s.header = merged
	// The merged header, so a "crit" placed in the unprotected header (where
	// RFC 7515 forbids it) is refused too.
	if err := checkJWSHeaderExtensions(s.header); err != nil {
		return s, err
	}

	alg, ok := s.header["alg"].(string)
	if !ok || alg == "" {
		return s, fmt.Errorf("%w: signing method (alg) is unspecified", jwt.ErrTokenUnverifiable)
	}
	method := jwt.GetSigningMethod(alg)
	if method == nil {
		return s, fmt.Errorf("%w: signing method (alg) is unavailable", jwt.ErrTokenUnverifiable)
	}
	s.method = method
	return s, nil
}

// optionalMap returns a pointer to m, or nil when m is absent (nil), so an
// empty-but-present map survives omitempty.
func optionalMap(m map[string]any) *map[string]any {
	if m == nil {
		return nil
	}
	return &m
}

// isBase64URLText reports whether s is unpadded base64url text. go-jose decodes
// the JWE parts with a decoder that skips CR and LF, so without this check
// they could carry line breaks into everything that handles the raw text.
func isBase64URLText(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isBase64URLByte(s[i]) {
			return false
		}
	}
	return true
}

// sameKey reports whether two loaded keys are the same key. Every key type the
// loaders return is a []byte secret or a standard library key with an Equal
// method; anything else is never treated as a duplicate, so the worst a new
// type can cost is a repeated attempt.
func sameKey(a, b any) bool {
	if sa, ok := a.([]byte); ok {
		sb, ok := b.([]byte)
		return ok && bytes.Equal(sa, sb)
	}
	if ka, ok := a.(interface{ Equal(crypto.PrivateKey) bool }); ok {
		return ka.Equal(b)
	}
	if ka, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return ka.Equal(b)
	}
	return false
}

// isRedundantTopEncryptedKey reports whether a General JWE's top-level
// encrypted_key is a string equal to recipients[0].encrypted_key.
func isRedundantTopEncryptedKey(raw map[string]any) bool {
	top, ok := raw["encrypted_key"].(string)
	if !ok {
		return false
	}
	recipients, ok := raw["recipients"].([]any)
	if !ok || len(recipients) == 0 {
		return false
	}
	first, ok := recipients[0].(map[string]any)
	if !ok {
		return false
	}
	key, ok := first["encrypted_key"].(string)
	return ok && key == top
}

// parseJSONJWE strictly decodes a Flattened or General JWE JSON Serialization
// object (RFC 7516 §7.2) and validates it with go-jose's ParseEncryptedJSON.
func parseJSONJWE(tokenStr string, raw map[string]any) (*jose.JSONWebEncryption, map[string]any, *jweJSONSerialization, error) {
	_, hasRecipients := raw["recipients"]
	_, hasTopHeader := raw["header"]
	_, hasTopEncKey := raw["encrypted_key"]
	if hasRecipients && hasTopHeader {
		return nil, nil, nil, errors.New(`parsing JWE JSON: cannot combine "recipients" with top-level "header"`)
	}
	// go-jose ignores a top-level encrypted_key whenever recipients is present,
	// so one that says something else is a hidden, unused member and is
	// refused. A copy of the first recipient's key is allowed: go-jose's own
	// FullSerialize writes exactly that into every General JWE it produces.
	if hasRecipients && hasTopEncKey && !isRedundantTopEncryptedKey(raw) {
		return nil, nil, nil, errors.New(`parsing JWE JSON: cannot combine "recipients" with a top-level "encrypted_key" that differs from the first recipient's`)
	}

	jwe, err := jose.ParseEncryptedJSON(tokenStr, allKeyAlgorithms, allContentEncryptions)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parsing JWE JSON: %w", err)
	}

	// Strictly decode protected header (with exact json.Number & no trailing data).
	protected := map[string]any{}
	if rawProt, present := raw["protected"]; present {
		protB64, ok := rawProt.(string)
		if !ok {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "protected" must be a base64url string`)
		}
		if protB64 != "" {
			protBytes, err := decodeBase64URLStrict(protB64)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("parsing JWE JSON: decoding protected header: %w", err)
			}
			if err := decodeJSON(protBytes, &protected); err != nil {
				return nil, nil, nil, fmt.Errorf("parsing JWE JSON: parsing protected header: %w", err)
			}
			if protected == nil {
				return nil, nil, nil, errors.New("parsing JWE JSON: parsing protected header: expected JSON object")
			}
		}
	}

	meta := &jweJSONSerialization{
		decryptedIdx: -1,
	}

	if rawUnprot, present := raw["unprotected"]; present {
		unprotMap, ok := rawUnprot.(map[string]any)
		if !ok || unprotMap == nil {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "unprotected" must be a JSON object`)
		}
		meta.unprotected = unprotMap
	}

	if rawIV, present := raw["iv"]; present {
		s, ok := rawIV.(string)
		if !ok {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "iv" must be a base64url string`)
		}
		if !isBase64URLText(s) {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "iv" must be a base64url string`)
		}
		meta.iv = s
	}
	if rawCT, present := raw["ciphertext"]; present {
		s, ok := rawCT.(string)
		if !ok {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "ciphertext" must be a base64url string`)
		}
		if !isBase64URLText(s) {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "ciphertext" must be a base64url string`)
		}
		meta.ciphertext = s
	}
	if rawTag, present := raw["tag"]; present {
		s, ok := rawTag.(string)
		if !ok {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "tag" must be a base64url string`)
		}
		if !isBase64URLText(s) {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "tag" must be a base64url string`)
		}
		meta.tag = s
	}
	if rawAAD, present := raw["aad"]; present {
		s, ok := rawAAD.(string)
		if !ok {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "aad" must be a base64url string`)
		}
		aadBytes, err := decodeBase64URLStrict(s)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parsing JWE JSON: decoding aad: %w", err)
		}
		meta.aad = s
		meta.aadBytes = aadBytes
	}

	if hasRecipients {
		meta.serialization = "general"
		recList, ok := raw["recipients"].([]any)
		if !ok || len(recList) == 0 {
			return nil, nil, nil, errors.New(`parsing JWE JSON: "recipients" must be a non-empty array`)
		}
		meta.recipients = make([]jweJSONRecipient, 0, len(recList))
		for i, item := range recList {
			recMap, ok := item.(map[string]any)
			if !ok || recMap == nil {
				return nil, nil, nil, fmt.Errorf("parsing JWE JSON: recipients[%d] must be a JSON object", i)
			}
			var r jweJSONRecipient
			if rawHdr, ok := recMap["header"]; ok {
				hdrMap, ok := rawHdr.(map[string]any)
				if !ok || hdrMap == nil {
					return nil, nil, nil, fmt.Errorf(`parsing JWE JSON: recipients[%d] "header" must be a JSON object`, i)
				}
				r.header = hdrMap
			}
			if rawEK, ok := recMap["encrypted_key"]; ok {
				ek, ok := rawEK.(string)
				if !ok {
					return nil, nil, nil, fmt.Errorf(`parsing JWE JSON: recipients[%d] "encrypted_key" must be a string`, i)
				}
				if !isBase64URLText(ek) {
					return nil, nil, nil, fmt.Errorf(`parsing JWE JSON: recipients[%d] "encrypted_key" must be a base64url string`, i)
				}
				r.encryptedKey = ek
			}
			if _, err := mergeDisjointHeaders(protected, meta.unprotected, r.header); err != nil {
				return nil, nil, nil, fmt.Errorf("parsing JWE JSON: recipients[%d]: %w", i, err)
			}
			meta.recipients = append(meta.recipients, r)
		}
	} else {
		meta.serialization = "flattened"
		var r jweJSONRecipient
		if hasTopHeader {
			hdrMap, ok := raw["header"].(map[string]any)
			if !ok || hdrMap == nil {
				return nil, nil, nil, errors.New(`parsing JWE JSON: "header" must be a JSON object`)
			}
			r.header = hdrMap
		}
		if hasTopEncKey {
			ek, ok := raw["encrypted_key"].(string)
			if !ok {
				return nil, nil, nil, errors.New(`parsing JWE JSON: "encrypted_key" must be a string`)
			}
			if !isBase64URLText(ek) {
				return nil, nil, nil, errors.New(`parsing JWE JSON: "encrypted_key" must be a base64url string`)
			}
			r.encryptedKey = ek
		}
		if _, err := mergeDisjointHeaders(protected, meta.unprotected, r.header); err != nil {
			return nil, nil, nil, fmt.Errorf("parsing JWE JSON: %w", err)
		}
		meta.recipients = []jweJSONRecipient{r}
	}

	return jwe, protected, meta, nil
}

// mergeDisjointHeaders merges header maps while enforcing RFC 7515 §7.2.1 /
// RFC 7516 §7.2.1 that protected and unprotected headers must not share
// duplicate header parameter names.
func mergeDisjointHeaders(hdrs ...map[string]any) (map[string]any, error) {
	merged := map[string]any{}
	for _, h := range hdrs {
		for k, v := range h {
			if _, exists := merged[k]; exists {
				return nil, fmt.Errorf("duplicate header parameter %q across protected and unprotected headers", k)
			}
			merged[k] = v
		}
	}
	return merged, nil
}

func decodeBase64URLStrict(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64url value must not contain line breaks")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// recipientEffectiveHeader returns the merged JOSE header (protected +
// unprotected + per-recipient header) for one recipient of a JWE JSON token.
func jweRecipientHeader(protected map[string]any, meta *jweJSONSerialization, idx int) map[string]any {
	merged := map[string]any{}
	maps.Copy(merged, protected)
	if meta != nil {
		maps.Copy(merged, meta.unprotected)
		if idx >= 0 && idx < len(meta.recipients) {
			maps.Copy(merged, meta.recipients[idx].header)
		}
	}
	return merged
}

// decryptJSONJWE decrypts a Flattened or General JWE JSON Serialization token.
// For a multi-recipient JWE, each recipient's effective kid/alg is used to
// load a key from keys.decrypt and tried with DecryptMulti until one succeeds.
func decryptJSONJWE(jwe *jose.JSONWebEncryption, protected map[string]any, meta *jweJSONSerialization, keys tokenKeys) ([]byte, int, error) {
	if len(meta.recipients) <= 1 {
		hdr := jweRecipientHeader(protected, meta, 0)
		plaintext, err := decryptJWE(jwe, hdr, keys)
		if err != nil {
			return nil, -1, err
		}
		return plaintext, 0, nil
	}

	// Every recipient's kid is checked before anything is decrypted, so a
	// malformed one fails the token wherever it sits: checked lazily, it was
	// skipped whenever an earlier recipient's key decrypted.
	selectors := make([]keySelector, len(meta.recipients))
	for i := range meta.recipients {
		hdr := jweRecipientHeader(protected, meta, i)
		kid, err := headerKID(hdr)
		if err != nil {
			return nil, -1, err
		}
		alg, _ := hdr["alg"].(string)
		selectors[i] = keySelector{kid: kid, use: "enc", alg: alg}
	}

	// DecryptMulti tries a key against every recipient, so each distinct key
	// is tried once. Retrying it per recipient made a wrong key cost N² key
	// unwraps — PBES2 ones included — instead of N.
	var firstLoadErr, firstDecryptErr error
	anyLoaded := false
	seen := map[keySelector]bool{}
	var tried []any
	for _, sel := range selectors {
		if seen[sel] {
			continue
		}
		seen[sel] = true
		key, err := loadKeyForToken(keys.files, keys.decrypt, sel)
		if err != nil {
			if firstLoadErr == nil {
				firstLoadErr = err
			}
			continue
		}
		anyLoaded = true
		if slices.ContainsFunc(tried, func(k any) bool { return sameKey(k, key) }) {
			continue
		}
		tried = append(tried, key)
		idx, _, plaintext, err := jwe.DecryptMulti(key)
		if err == nil {
			return plaintext, idx, nil
		}
		if firstDecryptErr == nil {
			firstDecryptErr = err
		}
	}
	if !anyLoaded {
		return nil, -1, fmt.Errorf("loading decryption key: %w", firstLoadErr)
	}
	return nil, -1, fmt.Errorf("decrypting JWE: %w", firstDecryptErr)
}

// checkExpectedAlgForJWSJSON verifies that every signature entry's effective
// alg matches expectedAlg when --alg is set.
func checkExpectedAlgForJWSJSON(jws *parsedJSONJWS, expectedAlg string) error {
	if expectedAlg == "" {
		return nil
	}
	for _, s := range jws.signatures {
		if err := checkExpectedAlg(s.method.Alg(), expectedAlg); err != nil {
			return err
		}
	}
	return nil
}

// checkExpectedAlgForJWEJSON verifies that every recipient's effective alg
// matches expectedAlg when --alg is set.
func checkExpectedAlgForJWEJSON(protected map[string]any, meta *jweJSONSerialization, expectedAlg string) error {
	if expectedAlg == "" {
		return nil
	}
	for i := range meta.recipients {
		hdr := jweRecipientHeader(protected, meta, i)
		alg, _ := hdr["alg"].(string)
		if err := checkExpectedAlg(alg, expectedAlg); err != nil {
			return err
		}
	}
	return nil
}

// parseRawCompactJWS parses a compact 3-segment JWS carrying a raw non-JSON
// payload (RFC 7515). It is only invoked when parseUnverifiedJWT rejects the
// payload, and deliberately refuses:
//   - tokens carrying typ: "JWT" (case-insensitive), which RFC 7519 requires to
//     carry a JSON object claims set;
//   - payloads whose first non-whitespace byte is '{' (attempted JSON object
//     with trailing or malformed JSON, preserving parser-differential defenses);
//   - payloads that decode as valid non-object JSON such as literal null or
//     arrays (preserving existing strict JWT rejection tests).
func parseRawCompactJWS(tokenStr string) (*parsedJWT, bool) {
	parts, ok := splitCompactJWT(tokenStr)
	if !ok {
		return nil, false
	}

	headerData, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	header := map[string]any{}
	if err := decodeJSON(headerData, &header); err != nil || header == nil {
		return nil, false
	}
	// A token that declares itself a JWT ("JWT", or its media type
	// "application/jwt", RFC 7519 §5.1) is held to the JWT rules.
	if typ, ok := header["typ"].(string); ok && (strings.EqualFold(typ, "jwt") || strings.EqualFold(typ, "application/jwt")) {
		return nil, false
	}
	// parseUnverifiedJWT, which runs first, reports why.
	if checkJWSHeaderExtensions(header) != nil {
		return nil, false
	}

	alg, ok := header["alg"].(string)
	if !ok {
		return nil, false
	}
	method := jwt.GetSigningMethod(alg)
	if method == nil {
		return nil, false
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return nil, false
	}
	var anyJSON any
	if err := decodeJSON(payload, &anyJSON); err == nil {
		return nil, false
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, false
	}

	return &parsedJWT{
		header:     header,
		parts:      parts,
		rawPayload: payload,
		method:     method,
		signature:  signature,
	}, true
}

// --- Human Renderers ---------------------------------------------------------

func renderJSONJWSHuman(w io.Writer, f *jsonFormatter, l *tokenLayer) error {
	jws := l.jsonJWS

	if len(jws.signatures) == 1 {
		s := jws.signatures[0]
		if s.protected != nil {
			if err := printSection(w, f, "Protected Header", s.protected); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		if s.unprotected != nil {
			if err := printSection(w, f, "Unprotected Header", s.unprotected); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		if err := printCertificates(w, summarizeX5C(s.header)); err != nil {
			return err
		}
		if err := renderJSONJWSPayload(w, f, jws); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := printSignature(w, s.sigB64); err != nil {
			return err
		}
		if s.sig == nil {
			return nil
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := printVerdict(w, "Signature", s.sig.valid, s.sig.reason); err != nil {
			return err
		}
		if !s.sig.valid {
			return fmt.Errorf("%w: %s", errInvalidSignature, s.sig.reason)
		}
		return nil
	}

	// General JWS JSON Serialization with multiple signatures.
	if err := renderJSONJWSPayload(w, f, jws); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if err := labelStyle.fprintln(w, "Signatures"); err != nil {
		return err
	}

	var firstInvalid error
	for i, s := range jws.signatures {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := keyStyle.fprintf(w, "[%d]\n", i); err != nil {
			return err
		}
		if s.protected != nil {
			if err := printSection(w, f, "Protected Header", s.protected); err != nil {
				return err
			}
		}
		if s.unprotected != nil {
			if err := printSection(w, f, "Unprotected Header", s.unprotected); err != nil {
				return err
			}
		}
		if err := printCertificates(w, summarizeX5C(s.header)); err != nil {
			return err
		}
		if err := printSignature(w, s.sigB64); err != nil {
			return err
		}
		if s.skipped != "" {
			if err := dimStyle.fprintf(w, "Signature: not checked\n  %s\n", escapeCertText(s.skipped)); err != nil {
				return err
			}
		}
		if s.sig != nil {
			if err := printVerdict(w, "Signature", s.sig.valid, s.sig.reason); err != nil {
				return err
			}
			if !s.sig.valid && firstInvalid == nil {
				firstInvalid = fmt.Errorf("%w: signature [%d]: %s", errInvalidSignature, i, s.sig.reason)
			}
		}
	}
	return firstInvalid
}

func renderJSONJWSPayload(w io.Writer, f *jsonFormatter, jws *parsedJSONJWS) error {
	if jws.claims != nil {
		display := maps.Clone(jws.claims)
		formatTimestamps(display)
		return printSection(w, f, "Payload", map[string]any(display))
	}
	if jws.hasJSONValue {
		return printSection(w, f, "Payload", jws.jsonValue)
	}
	if err := labelStyle.fprintln(w, "Payload"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, escapeTerminalText(jws.rawPayload))
	return err
}

func renderJSONJWEHeadersAndMeta(w io.Writer, f *jsonFormatter, l *tokenLayer) error {
	meta := l.jweJSON
	if len(l.header) > 0 {
		if err := printSection(w, f, "Protected Header", l.header); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := printCertificates(w, summarizeX5C(l.header)); err != nil {
			return err
		}
	}
	if len(meta.unprotected) > 0 {
		if err := printSection(w, f, "Shared Unprotected Header", meta.unprotected); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		// x5c may sit in any part of the JOSE header, not only the protected one.
		if err := printCertificates(w, summarizeX5C(meta.unprotected)); err != nil {
			return err
		}
	}
	if meta.aad != "" {
		if err := labelStyle.fprintln(w, "AAD"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, escapeTerminalText(meta.aadBytes)); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	showRecipients := meta.serialization == "general" || (len(meta.recipients) == 1 && len(meta.recipients[0].header) > 0)
	if showRecipients {
		if err := labelStyle.fprintln(w, "Recipients"); err != nil {
			return err
		}
		for i, r := range meta.recipients {
			suffix := ""
			if l.decrypted && meta.decryptedIdx == i {
				suffix = " (decrypted)"
			}
			if err := keyStyle.fprintf(w, "  [%d]%s\n", i, suffix); err != nil {
				return err
			}
			if len(r.header) > 0 {
				pretty, err := f.Marshal(r.header)
				if err != nil {
					return fmt.Errorf("formatting recipient header: %w", err)
				}
				if err := writeFormattedJSON(w, pretty); err != nil {
					return err
				}
				if err := printCertificates(w, summarizeX5C(r.header)); err != nil {
					return err
				}
			}
			if err := dimStyle.fprintf(w, "    Encrypted Key: %s\n", partSize(r.encryptedKey)); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	if !l.decrypted {
		if err := labelStyle.fprintln(w, "Encrypted Parts"); err != nil {
			return err
		}
		if !showRecipients && len(meta.recipients) == 1 {
			if err := dimStyle.fprintf(w, "  Encrypted Key: %s\n", partSize(meta.recipients[0].encryptedKey)); err != nil {
				return err
			}
		}
		if err := dimStyle.fprintf(w, "  IV:            %s\n", partSize(meta.iv)); err != nil {
			return err
		}
		if err := dimStyle.fprintf(w, "  Ciphertext:    %s\n", partSize(meta.ciphertext)); err != nil {
			return err
		}
		return dimStyle.fprintf(w, "  Auth Tag:      %s\n", partSize(meta.tag))
	}
	if l.nested != nil {
		return renderNestedHuman(w, f, l.nested)
	}
	return printPlaintext(w, f, l.plaintext)
}

// --- JSON Renderers ----------------------------------------------------------

type jwsJSONSigOut struct {
	// A pointer so an explicitly empty protected header ("e30", {}) is kept,
	// separate from an absent one.
	ProtectedHeader *map[string]any `json:"protectedHeader,omitempty"`
	Header          map[string]any  `json:"header,omitempty"`
	Certificates    []certJSON      `json:"certificates,omitempty"`
	Signature       string          `json:"signature"`
	SignatureValid  *bool           `json:"signatureValid,omitempty"`
	// SignatureSkipped says why a key was given but this entry not checked.
	SignatureSkipped string `json:"signatureSkipped,omitempty"`
}

type jwsJSONOut struct {
	Serialization string `json:"serialization"`
	Payload       *any   `json:"payload"`
	// PayloadEncoding is as in jwtJSON.
	PayloadEncoding string          `json:"payloadEncoding,omitempty"`
	Signatures      []jwsJSONSigOut `json:"signatures"`
	ClaimsValid     *bool           `json:"claimsValid,omitempty"`
}

type jweJSONRecipientOut struct {
	Header            map[string]any `json:"header,omitempty"`
	EncryptedKeyBytes int            `json:"encryptedKeyBytes"`
	Certificates      []certJSON     `json:"certificates,omitempty"`
}

func buildJSONJWSOut(l *tokenLayer) *jwsJSONOut {
	jws := l.jsonJWS
	var payload any
	var encoding string
	switch {
	case jws.claims != nil:
		payload = map[string]any(jws.claims)
	case jws.hasJSONValue:
		payload = jws.jsonValue
	default:
		payload, encoding = textOrBase64URL(jws.rawPayload)
	}

	sigs := make([]jwsJSONSigOut, 0, len(jws.signatures))
	for _, s := range jws.signatures {
		entry := jwsJSONSigOut{
			ProtectedHeader:  optionalMap(s.protected),
			Header:           s.unprotected,
			Certificates:     certificatesJSON(s.header),
			Signature:        s.sigB64,
			SignatureSkipped: s.skipped,
		}
		if s.sig != nil {
			v := s.sig.valid
			entry.SignatureValid = &v
		}
		sigs = append(sigs, entry)
	}
	return &jwsJSONOut{
		Serialization:   jws.serialization,
		Payload:         &payload,
		PayloadEncoding: encoding,
		Signatures:      sigs,
	}
}

func jsonJWEParts(meta *jweJSONSerialization) *jweEncrypted {
	var ekBytes *int
	if len(meta.recipients) == 1 {
		ekBytes = intPtr(base64URLLen(meta.recipients[0].encryptedKey))
	}
	return &jweEncrypted{
		EncryptedKeyBytes: ekBytes,
		IVBytes:           base64URLLen(meta.iv),
		CiphertextBytes:   base64URLLen(meta.ciphertext),
		AuthTagBytes:      base64URLLen(meta.tag),
	}
}

func jsonJWERecipientsOut(meta *jweJSONSerialization) []jweJSONRecipientOut {
	out := make([]jweJSONRecipientOut, 0, len(meta.recipients))
	for _, r := range meta.recipients {
		out = append(out, jweJSONRecipientOut{
			Header:            r.header,
			EncryptedKeyBytes: base64URLLen(r.encryptedKey),
			Certificates:      certificatesJSON(r.header),
		})
	}
	return out
}
