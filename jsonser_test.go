package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func signCompactRawJWS(t *testing.T, header map[string]any, payload []byte, method jwt.SigningMethod, key any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	hB64 := base64.RawURLEncoding.EncodeToString(hb)
	pB64 := base64.RawURLEncoding.EncodeToString(payload)
	sig, err := method.Sign(hB64+"."+pB64, key)
	if err != nil {
		t.Fatalf("sign raw JWS: %v", err)
	}
	return hB64 + "." + pB64 + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeFlattenedJWSJSON(t *testing.T, protected, unprotected map[string]any, payload []byte, method jwt.SigningMethod, key any) string {
	t.Helper()
	pB64 := base64.RawURLEncoding.EncodeToString(payload)
	var protB64 string
	if protected != nil {
		hb, err := json.Marshal(protected)
		if err != nil {
			t.Fatalf("marshal protected: %v", err)
		}
		protB64 = base64.RawURLEncoding.EncodeToString(hb)
	}
	sig, err := method.Sign(protB64+"."+pB64, key)
	if err != nil {
		t.Fatalf("sign flattened JWS: %v", err)
	}
	obj := map[string]any{
		"payload":   pB64,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	}
	if protected != nil {
		obj["protected"] = protB64
	}
	if unprotected != nil {
		obj["header"] = unprotected
	}
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		t.Fatalf("marshal JWS JSON: %v", err)
	}
	return string(out)
}

func makeGeneralJWSJSON(t *testing.T, payload []byte, entries []struct {
	protected   map[string]any
	unprotected map[string]any
	method      jwt.SigningMethod
	key         any
}) string {
	t.Helper()
	pB64 := base64.RawURLEncoding.EncodeToString(payload)
	sigs := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		var protB64 string
		if e.protected != nil {
			hb, err := json.Marshal(e.protected)
			if err != nil {
				t.Fatalf("marshal protected: %v", err)
			}
			protB64 = base64.RawURLEncoding.EncodeToString(hb)
		}
		sig, err := e.method.Sign(protB64+"."+pB64, e.key)
		if err != nil {
			t.Fatalf("sign general JWS entry: %v", err)
		}
		m := map[string]any{
			"signature": base64.RawURLEncoding.EncodeToString(sig),
		}
		if e.protected != nil {
			m["protected"] = protB64
		}
		if e.unprotected != nil {
			m["header"] = e.unprotected
		}
		sigs = append(sigs, m)
	}
	out, err := json.Marshal(map[string]any{
		"payload":    pB64,
		"signatures": sigs,
	})
	if err != nil {
		t.Fatalf("marshal general JWS JSON: %v", err)
	}
	return string(out)
}

func encryptMultiJWEJSON(t *testing.T, recipients []jose.Recipient, plaintext, aad []byte) string {
	t.Helper()
	enc, err := jose.NewMultiEncrypter(jose.A256GCM, recipients, nil)
	if err != nil {
		t.Fatalf("NewMultiEncrypter: %v", err)
	}
	var obj *jose.JSONWebEncryption
	if len(aad) > 0 {
		obj, err = enc.EncryptWithAuthData(plaintext, aad)
	} else {
		obj, err = enc.Encrypt(plaintext)
	}
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return obj.FullSerialize()
}

func TestJSONSer_FlattenedJWSWithProtectedAndUnprotectedHeaders(t *testing.T) {
	rsaKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)

	// Unprotected header contains spaces inside a string value — sanitizeToken
	// must NOT strip spaces inside JSON serialization!
	jws := makeFlattenedJWSJSON(t,
		map[string]any{"alg": "RS256", "typ": "JWT"},
		map[string]any{"kid": "key with spaces"},
		[]byte(`{"sub":"alice","exp":1767229200}`),
		jwt.SigningMethodRS256,
		rsaKey,
	)

	out, stderr, err := runCLI(t, "--color=never", "--key", pubFile, "--at", "1767225600", "--verify-claims", "--sub", "alice", jws)
	if err != nil {
		t.Fatalf("unexpected error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"Protected Header",
		`"alg": "RS256"`,
		"Unprotected Header",
		`"kid": "key with spaces"`,
		"Payload",
		`"sub": "alice"`,
		"2026-01-01T01:00:00Z (1767229200",
		"Signature: VALID",
		"Claims: VALID",
	)

	// --json output
	jsonOut, _, err := runCLI(t, "--json", "--key", pubFile, "--at", "1767225600", "--verify-claims", jws)
	if err != nil {
		t.Fatalf("json error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, jsonOut)
	}
	if doc["serialization"] != "flattened" || doc["claimsValid"] != true {
		t.Fatalf("unexpected flattened JWS JSON: %#v", doc)
	}
	sigs := doc["signatures"].([]any)
	sig0 := sigs[0].(map[string]any)
	if sig0["signatureValid"] != true {
		t.Errorf("sig0.signatureValid = %v, want true", sig0["signatureValid"])
	}
	if hdr := sig0["header"].(map[string]any); hdr["kid"] != "key with spaces" {
		t.Errorf("spaces in unprotected header were corrupted: %#v", hdr)
	}

	// --claim extraction works on JSON object payload.
	claimOut, _, err := runCLI(t, "--key", pubFile, "--claim", "sub", jws)
	if err != nil {
		t.Fatalf("--claim error: %v", err)
	}
	if strings.TrimSpace(claimOut) != "alice" {
		t.Errorf("--claim sub = %q, want alice", claimOut)
	}

	// Unprotected-only header (no "protected" field; signing input is "." + payloadB64).
	unprotOnly := makeFlattenedJWSJSON(t,
		nil,
		map[string]any{"alg": "RS256"},
		[]byte(`{"sub":"bob"}`),
		jwt.SigningMethodRS256,
		rsaKey,
	)
	out, _, err = runCLI(t, "--color=never", "--key", pubFile, unprotOnly)
	if err != nil {
		t.Fatalf("unprotected-only flattened JWS error: %v", err)
	}
	assertOutputContains(t, out, "Unprotected Header", `"sub": "bob"`, "Signature: VALID")
}

func TestJSONSer_FlattenedJWSNullAndRawPayloads(t *testing.T) {
	secret := []byte("super-secret-hmac-key")
	keyArg := "raw:" + string(secret)

	// Explicit JSON literal null payload must be preserved in --json.
	nullJWS := makeFlattenedJWSJSON(t,
		map[string]any{"alg": "HS256"},
		nil,
		[]byte(`null`),
		jwt.SigningMethodHS256,
		secret,
	)
	jsonOut, _, err := runCLI(t, "--json", "--key", keyArg, nullJWS)
	if err != nil {
		t.Fatalf("null payload JWS error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if val, present := doc["payload"]; !present || val != nil {
		t.Errorf("explicit null payload must be present as null, got present=%v val=%#v", present, val)
	}

	// Raw non-JSON text payload in Flattened JWS JSON Serialization.
	rawJWS := makeFlattenedJWSJSON(t,
		map[string]any{"alg": "HS256", "cty": "text/plain"},
		nil,
		[]byte("Hello, RFC 7515!"),
		jwt.SigningMethodHS256,
		secret,
	)
	out, _, err := runCLI(t, "--color=never", "--key", keyArg, rawJWS)
	if err != nil {
		t.Fatalf("raw JWS JSON error: %v", err)
	}
	assertOutputContains(t, out, "Payload", "Hello, RFC 7515!", "Signature: VALID")

	// --verify-claims fails closed on non-object JWS payload.
	_, _, err = runCLI(t, "--color=never", "--verify-claims", rawJWS)
	if !errors.Is(err, errInvalidClaims) {
		t.Fatalf("expected errInvalidClaims on raw JWS payload, got %v", err)
	}

	// --payload prints raw payload text.
	pOut, _, err := runCLI(t, "--key", keyArg, "--payload", rawJWS)
	if err != nil {
		t.Fatalf("--payload error: %v", err)
	}
	if strings.TrimSpace(pOut) != "Hello, RFC 7515!" {
		t.Errorf("--payload = %q, want %q", pOut, "Hello, RFC 7515!")
	}
}

func TestJSONSer_GeneralJWSMultiSignature(t *testing.T) {
	rsaKey := generateRSAKey(t)
	ecKey := generateECKey(t)
	jwksFile := writeJWKSetFile(t, "multi-jwks.json",
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "rsa-1", Use: "sig", Algorithm: "RS256"},
		jose.JSONWebKey{Key: &ecKey.PublicKey, KeyID: "ec-1", Use: "sig", Algorithm: "ES256"},
	)

	jws := makeGeneralJWSJSON(t, []byte(`{"sub":"multi","scope":"read"}`), []struct {
		protected   map[string]any
		unprotected map[string]any
		method      jwt.SigningMethod
		key         any
	}{
		{
			protected:   map[string]any{"alg": "RS256"},
			unprotected: map[string]any{"kid": "rsa-1"},
			method:      jwt.SigningMethodRS256,
			key:         rsaKey,
		},
		{
			protected:   map[string]any{"alg": "ES256"},
			unprotected: map[string]any{"kid": "ec-1"},
			method:      jwt.SigningMethodES256,
			key:         ecKey,
		},
	})

	// Both signatures verify VALID against the shared JWK Set.
	out, stderr, err := runCLI(t, "--color=never", "--key", jwksFile, jws)
	if err != nil {
		t.Fatalf("multi-sig JWS error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"Payload",
		`"sub": "multi"`,
		"Signatures",
		"[0]",
		`"kid": "rsa-1"`,
		"[1]",
		`"kid": "ec-1"`,
		"Signature: VALID",
	)
	if strings.Count(out, "Signature: VALID") != 2 {
		t.Errorf("expected 2 Signature: VALID verdicts, got:\n%s", out)
	}

	// --alg pins every signature in General JWS (fails closed when one differs).
	_, _, err = runCLI(t, "--alg", "RS256", jws)
	if err == nil || !strings.Contains(err.Error(), "does not match expected --alg") {
		t.Fatalf("expected --alg mismatch on mixed-alg General JWS, got %v", err)
	}

	// Tamper signature [1]: [0] stays VALID, [1] reports INVALID, and exit status is nonzero.
	otherEC := generateECKey(t)
	tampered := makeGeneralJWSJSON(t, []byte(`{"sub":"multi"}`), []struct {
		protected   map[string]any
		unprotected map[string]any
		method      jwt.SigningMethod
		key         any
	}{
		{
			protected:   map[string]any{"alg": "RS256"},
			unprotected: map[string]any{"kid": "rsa-1"},
			method:      jwt.SigningMethodRS256,
			key:         rsaKey,
		},
		{
			protected:   map[string]any{"alg": "ES256"},
			unprotected: map[string]any{"kid": "ec-1"},
			method:      jwt.SigningMethodES256,
			key:         otherEC,
		},
	})
	out, _, err = runCLI(t, "--color=never", "--key", jwksFile, tampered)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature when one signature fails, got %v", err)
	}
	assertOutputContains(t, out, "Signature: VALID", "Signature: INVALID")
}

func TestJSONSer_JWSRejectionsAndAlgConfusion(t *testing.T) {
	rsaKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)

	// Duplicate header parameter across protected and unprotected headers.
	dupHdr := makeFlattenedJWSJSON(t,
		map[string]any{"alg": "RS256", "kid": "a"},
		map[string]any{"kid": "b"},
		[]byte(`{"sub":"x"}`),
		jwt.SigningMethodRS256,
		rsaKey,
	)
	_, _, err := runCLI(t, dupHdr)
	if err == nil || !strings.Contains(err.Error(), "duplicate header parameter") {
		t.Fatalf("expected duplicate header parameter error, got %v", err)
	}

	// Both "payload" and "ciphertext" rejected.
	_, _, err = runCLI(t, `{"payload":"e30","ciphertext":"abc","signature":"sig"}`)
	if err == nil || !strings.Contains(err.Error(), `both "payload" and "ciphertext"`) {
		t.Fatalf("expected ambiguous JWS/JWE error, got %v", err)
	}

	// Both "signature" and "signatures" rejected.
	_, _, err = runCLI(t, `{"payload":"e30","signature":"sig","signatures":[]}`)
	if err == nil || !strings.Contains(err.Error(), `both "signatures" and "signature"`) {
		t.Fatalf("expected flattened+general conflict error, got %v", err)
	}

	// A General envelope mixed with Flattened top-level members is refused:
	// the top-level members would otherwise be silently ignored.
	general := makeGeneralJWSJSON(t, []byte(`{"sub":"x"}`), []struct {
		protected   map[string]any
		unprotected map[string]any
		method      jwt.SigningMethod
		key         any
	}{{protected: map[string]any{"alg": "RS256"}, method: jwt.SigningMethodRS256, key: rsaKey}})
	for _, member := range []string{`"protected":"e30"`, `"header":{"kid":"x"}`} {
		mixed := strings.TrimSuffix(general, "}") + "," + member + "}"
		_, _, err = runCLI(t, mixed)
		if err == nil || !strings.Contains(err.Error(), `cannot combine "signatures" with top-level`) {
			t.Fatalf("General JWS with %s: expected mixed-envelope error, got %v", member, err)
		}
	}
	// A top-level encrypted_key beside "recipients" is ignored by go-jose, so
	// one that differs from the first recipient's is refused. (A copy of it is
	// what go-jose's FullSerialize writes, and stays accepted: the General JWE
	// fixtures in TestJSONSer_JWEFlattenedGeneralMultiRecipientAndAAD carry it.)
	mixedJWE := `{"protected":"eyJlbmMiOiJBMjU2R0NNIn0","recipients":[{"header":{"alg":"RSA-OAEP-256"},"encrypted_key":"YWJj"}],"encrypted_key":"ZGVm","iv":"YWJj","ciphertext":"YWJj","tag":"YWJj"}`
	_, _, err = runCLI(t, mixedJWE)
	if err == nil || !strings.Contains(err.Error(), `top-level "encrypted_key" that differs`) {
		t.Fatalf("General JWE with a differing top-level encrypted_key: expected mixed-envelope error, got %v", err)
	}

	// Trailing JSON after JWS JSON rejected.
	_, _, err = runCLI(t, dupHdr+" {}")
	if err == nil || !strings.Contains(err.Error(), "multiple JSON values") {
		t.Fatalf("expected trailing JSON error, got %v", err)
	}

	// Algorithm confusion: HS256 signed with PEM public key bytes must be INVALID.
	pubBytes, _ := json.Marshal(jose.JSONWebKey{Key: &rsaKey.PublicKey})
	forged := makeFlattenedJWSJSON(t,
		map[string]any{"alg": "HS256"},
		nil,
		[]byte(`{"admin":true}`),
		jwt.SigningMethodHS256,
		pubBytes,
	)
	out, _, err := runCLI(t, "--color=never", "--key", pubFile, forged)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature for HS256 with RSA public key, got %v", err)
	}
	assertOutputContains(t, out, "Signature: INVALID")
}

func TestJSONSer_JWEFlattenedGeneralMultiRecipientAndAAD(t *testing.T) {
	rsa1 := generateRSAKey(t)
	rsa2 := generateDistinctRSAKey(t)
	sigKey := generateECKey(t)

	rsa2File := writeKeyFile(t, rsa2)
	jwksEncFile := writeJWKSetFile(t, "enc-jwks.json",
		jose.JSONWebKey{Key: rsa2, KeyID: "enc-2", Use: "enc", Algorithm: "RSA-OAEP-256"},
	)
	sigPubFile := writeECPublicKeyFile(t, &sigKey.PublicKey)

	innerJWT := signECJWTWithHeader(t, sigKey,
		map[string]any{"alg": "ES256", "typ": "JWT"},
		jwt.MapClaims{"sub": "multi-recipient-user", "exp": 1767229200},
	)

	// Multi-recipient General JWE JSON Serialization with AAD wrapping a signed JWT!
	multiJWE := encryptMultiJWEJSON(t,
		[]jose.Recipient{
			{Algorithm: jose.RSA_OAEP_256, Key: &rsa1.PublicKey, KeyID: "enc-1"},
			{Algorithm: jose.RSA_OAEP_256, Key: &rsa2.PublicKey, KeyID: "enc-2"},
		},
		[]byte(innerJWT),
		[]byte("session-aad-context"),
	)

	// 1. Undecrypted General JWE JSON shows Protected Header, AAD, Recipients, Encrypted Parts.
	out, _, err := runCLI(t, "--color=never", multiJWE)
	if err != nil {
		t.Fatalf("undecrypted multi-recipient JWE error: %v", err)
	}
	assertOutputContains(t, out,
		"Protected Header",
		`"enc": "A256GCM"`,
		"AAD",
		"session-aad-context",
		"Recipients",
		"[0]",
		`"kid": "enc-1"`,
		"[1]",
		`"kid": "enc-2"`,
		"Encrypted Parts",
		"Ciphertext:",
	)

	// 2. Decrypt with recipient 2's private key (via JWK Set) + verify inner JWT with --verify-key!
	out, stderr, err := runCLI(t, "--color=never", "--key", jwksEncFile, "--verify-key", sigPubFile, multiJWE)
	if err != nil {
		t.Fatalf("decrypt multi-recipient JWE error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"[1] (decrypted)",
		"Decrypted Payload (nested JWT)",
		`"sub": "multi-recipient-user"`,
		"Signature: VALID",
	)

	// 3. Direct PEM key for recipient 2 also decrypts via DecryptMulti!
	jsonOut, _, err := runCLI(t, "--json", "--key", rsa2File, "--verify-key", sigPubFile, multiJWE)
	if err != nil {
		t.Fatalf("multi-recipient JWE --json error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, jsonOut)
	}
	if doc["serialization"] != "general" || doc["aad"] != "session-aad-context" {
		t.Errorf("unexpected JWE JSON metadata: %#v", doc)
	}
	if doc["decryptedRecipient"] != json.Number("1") {
		t.Errorf("decryptedRecipient = %v, want 1", doc["decryptedRecipient"])
	}
	nested := doc["nested"].(map[string]any)
	if nested["signatureValid"] != true {
		t.Errorf("nested.signatureValid = %v, want true", nested["signatureValid"])
	}

	// 4. Flattened JWE JSON Serialization with direct encryption to one recipient.
	flatEnc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &rsa2.PublicKey},
		nil,
	)
	if err != nil {
		t.Fatalf("NewEncrypter: %v", err)
	}
	flatObj, err := flatEnc.Encrypt([]byte(`{"sub":"flat-jwe"}`))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	flatJWE := flatObj.FullSerialize()

	// Convert General-with-1-recipient to Flattened JWE JSON Serialization.
	var tmp map[string]any
	if err := decodeJSON([]byte(flatJWE), &tmp); err != nil {
		t.Fatalf("decode flatJWE: %v", err)
	}
	if _, hasRecs := tmp["recipients"]; hasRecs {
		rec := tmp["recipients"].([]any)[0].(map[string]any)
		delete(tmp, "recipients")
		if h, ok := rec["header"]; ok {
			tmp["header"] = h
		}
		if ek, ok := rec["encrypted_key"]; ok {
			tmp["encrypted_key"] = ek
		}
		b, _ := json.Marshal(tmp)
		flatJWE = string(b)
	}
	out, _, err = runCLI(t, "--color=never", "--key", rsa2File, flatJWE)
	if err != nil {
		t.Fatalf("flattened JWE error: %v", err)
	}
	assertOutputContains(t, out, "Decrypted Payload", `"sub": "flat-jwe"`)
}

func TestJSONSer_RawNonJSONCompactJWS(t *testing.T) {
	rsaKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)

	// RFC 7515 compact JWS carrying plain text (no "typ": "JWT").
	rawCompact := signCompactRawJWS(t,
		map[string]any{"alg": "RS256"},
		[]byte("The true sign of intelligence is not knowledge but imagination."),
		jwt.SigningMethodRS256,
		rsaKey,
	)

	out, stderr, err := runCLI(t, "--color=never", "--key", pubFile, rawCompact)
	if err != nil {
		t.Fatalf("raw compact JWS error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"Header",
		`"alg": "RS256"`,
		"Payload",
		"The true sign of intelligence is not knowledge but imagination.",
		"Signature: VALID",
	)

	// --json emits payload as a string and signatureValid: true.
	jsonOut, _, err := runCLI(t, "--json", "--key", pubFile, rawCompact)
	if err != nil {
		t.Fatalf("raw compact JWS --json error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if doc["payload"] != "The true sign of intelligence is not knowledge but imagination." || doc["signatureValid"] != true {
		t.Errorf("unexpected raw compact JWS JSON: %#v", doc)
	}

	// --verify-claims fails closed with reasonPayloadNotClaimSet.
	_, _, err = runCLI(t, "--color=never", "--verify-claims", rawCompact)
	if !errors.Is(err, errInvalidClaims) {
		t.Fatalf("expected errInvalidClaims on raw compact JWS, got %v", err)
	}

	// --payload prints raw text.
	pOut, _, err := runCLI(t, "--key", pubFile, "--payload", rawCompact)
	if err != nil {
		t.Fatalf("--payload error: %v", err)
	}
	if strings.TrimSpace(pOut) != "The true sign of intelligence is not knowledge but imagination." {
		t.Errorf("--payload = %q", pOut)
	}

	// jwtd diff works on raw compact JWS tokens!
	rawCompact2 := signCompactRawJWS(t,
		map[string]any{"alg": "RS256"},
		[]byte("Different raw payload"),
		jwt.SigningMethodRS256,
		rsaKey,
	)
	diffOut, _, err := runDiffCLI(t, "--color=never", "--key", pubFile, rawCompact, rawCompact2)
	if err != nil {
		t.Fatalf("diff raw compact JWS error: %v", err)
	}
	assertOutputContains(t, diffOut,
		"Payload",
		"- The true sign of intelligence is not knowledge but imagination.",
		"+ Different raw payload",
		"Token A: VALID",
		"Token B: VALID",
	)

	// Compact token with typ: "JWT" and raw non-JSON payload MUST still be rejected!
	jwtTypRaw := signCompactRawJWS(t,
		map[string]any{"alg": "RS256", "typ": "JWT"},
		[]byte("not json"),
		jwt.SigningMethodRS256,
		rsaKey,
	)
	_, _, err = runCLI(t, "--color=never", jwtTypRaw)
	if err == nil || !strings.Contains(err.Error(), "parsing JWT claims") {
		t.Fatalf("expected parsing JWT claims error when typ=JWT has non-JSON payload, got %v", err)
	}
}

func TestJSONSer_TerminalEscaping(t *testing.T) {
	secret := []byte("secret")
	rawJWS := makeFlattenedJWSJSON(t,
		map[string]any{"alg": "HS256"},
		map[string]any{"note": "\x1b[31mred\x7f\u0085\u202eevil"},
		[]byte("payload \x1b[32mgreen\x7f\u0085\u202eevil"),
		jwt.SigningMethodHS256,
		secret,
	)
	out, _, err := runCLI(t, "--color=never", rawJWS)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("raw ESC leaked into JSON Serialization output: %q", out)
	}
	assertEscapedControlRunes(t, []byte(out), '\u0085', '\u202e')
}

// Compile-time check that test key helpers match expected types.
var (
	_ *rsa.PrivateKey
	_ *ecdsa.PrivateKey
)

// TestJSONSer_JWERecipientKIDsCheckedUpFront pins that a non-string kid fails a
// multi-recipient JWE wherever it sits. Checked lazily, recipient [1]'s was
// never examined when recipient [0]'s key loaded and DecryptMulti succeeded.
func TestJSONSer_JWERecipientKIDsCheckedUpFront(t *testing.T) {
	k1, k2 := generateRSAKey(t), generateDistinctRSAKey(t)
	tok := encryptMultiJWEJSON(t,
		[]jose.Recipient{
			{Algorithm: jose.RSA_OAEP_256, Key: &k1.PublicKey, KeyID: "enc-1"},
			{Algorithm: jose.RSA_OAEP_256, Key: &k2.PublicKey, KeyID: "enc-2"},
		},
		[]byte(`{"sub":"x"}`), nil)
	if !strings.Contains(tok, `"kid":"enc-2"`) {
		t.Fatalf("fixture does not carry recipient [1]'s kid where expected: %s", tok)
	}
	// Per-recipient headers are unprotected, so this leaves the token decryptable.
	tampered := strings.Replace(tok, `"kid":"enc-2"`, `"kid":123`, 1)
	_, _, err := runCLI(t, "--color=never", "--key", writeKeyFile(t, k1), tampered)
	if !errors.Is(err, errNonStringKID) {
		t.Fatalf("err = %v, want a non-string kid refusal", err)
	}
}

func TestSameKey(t *testing.T) {
	k := generateRSAKey(t)
	file := writeKeyFile(t, k)
	a, err := loadKey(file)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadKey(file) // parsed again: a distinct value, the same key
	if err != nil {
		t.Fatal(err)
	}
	ec := generateECKey(t)
	ed := generateEd25519Key(t)
	cases := []struct {
		name string
		a, b any
		want bool
	}{
		{"same RSA key parsed twice", a, b, true},
		{"different RSA keys", k, generateDistinctRSAKey(t), false},
		{"RSA private vs public", k, &k.PublicKey, false},
		{"same RSA public key", &k.PublicKey, &k.PublicKey, true},
		{"same EC key", ec, ec, true},
		{"same Ed25519 key", ed, ed, true},
		{"equal secrets", []byte("secret"), []byte("secret"), true},
		{"different secrets", []byte("secret"), []byte("secreT"), false},
		{"secret vs key", []byte("secret"), k, false},
		{"unknown type", struct{}{}, struct{}{}, false},
	}
	for _, tc := range cases {
		if got := sameKey(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: sameKey = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestJSONSer_MultiSignaturePartialKey pins audit finding M1. One party's key
// verifies that party's signature on a General JWS; entries the key does not
// apply to are reported unchecked, not INVALID. A malformed kid anywhere is
// still a hard error, and a key that applies to no entry still fails.
func TestJSONSer_MultiSignaturePartialKey(t *testing.T) {
	rsaKey := generateRSAKey(t)
	ecKey := generateECKey(t)
	mk := func(ecKID any) string {
		return makeGeneralJWSJSON(t, []byte(`{"sub":"multi"}`), []struct {
			protected   map[string]any
			unprotected map[string]any
			method      jwt.SigningMethod
			key         any
		}{
			{protected: map[string]any{"alg": "RS256"}, unprotected: map[string]any{"kid": "rsa-1"}, method: jwt.SigningMethodRS256, key: rsaKey},
			{protected: map[string]any{"alg": "ES256"}, unprotected: map[string]any{"kid": ecKID}, method: jwt.SigningMethodES256, key: ecKey},
		})
	}
	tok := mk("ec-1")
	rsaOnlySet := writeJWKSetFile(t, "rsa-only.json",
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "rsa-1", Use: "sig", Algorithm: "RS256"})
	rsaPEM := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)

	for name, key := range map[string]string{"JWK Set without the co-signer": rsaOnlySet, "single PEM key": rsaPEM} {
		t.Run(name, func(t *testing.T) {
			out, _, err := runCLI(t, "--color=never", "--key", key, tok)
			if err != nil {
				t.Fatalf("err = %v, want success\n%s", err, out)
			}
			assertOutputContains(t, out, "Signature: VALID", "Signature: not checked")
			if strings.Contains(out, "INVALID") {
				t.Errorf("an entry the key does not apply to must not be INVALID:\n%s", out)
			}

			jsonOut, _, err := runCLI(t, "--json", "--key", key, tok)
			if err != nil {
				t.Fatalf("--json err = %v", err)
			}
			var m map[string]any
			if err := decodeJSON([]byte(jsonOut), &m); err != nil {
				t.Fatal(err)
			}
			sigs := m["signatures"].([]any)
			s0, s1 := sigs[0].(map[string]any), sigs[1].(map[string]any)
			if s0["signatureValid"] != true || s1["signatureValid"] != nil || s1["signatureSkipped"] == nil {
				t.Errorf("signatures = %#v", sigs)
			}
		})
	}

	// A key that applies and does not verify is still INVALID.
	wrongEC := generateECKey(t)
	bothSet := writeJWKSetFile(t, "both.json",
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "rsa-1", Use: "sig", Algorithm: "RS256"},
		jose.JSONWebKey{Key: &wrongEC.PublicKey, KeyID: "ec-1", Use: "sig", Algorithm: "ES256"})
	out, _, err := runCLI(t, "--color=never", "--key", bothSet, tok)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("wrong co-signer key: err = %v, want errInvalidSignature\n%s", err, out)
	}

	// A key that applies to no entry fails as a whole.
	otherSet := writeJWKSetFile(t, "other.json",
		jose.JSONWebKey{Key: &wrongEC.PublicKey, KeyID: "nobody", Use: "sig", Algorithm: "ES256"})
	if _, _, err := runCLI(t, "--key", otherSet, tok); err == nil || !strings.Contains(err.Error(), "signature verification") {
		t.Fatalf("no applicable entry: err = %v, want a signature verification error", err)
	}

	// A non-string kid is a hard error even when another entry verifies.
	if _, _, err := runCLI(t, "--key", rsaOnlySet, mk(123)); !errors.Is(err, errNonStringKID) {
		t.Fatalf("non-string kid: err = %v, want errNonStringKID", err)
	}
}

// TestJSONSer_JWEPartsMustBeStrictBase64URL pins that iv, ciphertext, tag, and
// encrypted_key carry nothing but base64url text, as protected and aad already
// had to: go-jose's decoder skips the CR and LF that would otherwise pass.
func TestJSONSer_JWEPartsMustBeStrictBase64URL(t *testing.T) {
	key := generateRSAKey(t)
	tok := encryptMultiJWEJSON(t,
		[]jose.Recipient{{Algorithm: jose.RSA_OAEP_256, Key: &key.PublicKey}}, []byte(`{"sub":"x"}`), nil)
	for _, member := range []string{"iv", "ciphertext", "tag", "encrypted_key"} {
		prefix := `"` + member + `":"`
		if !strings.Contains(tok, prefix) {
			t.Fatalf("fixture has no %s: %s", member, tok)
		}
		tampered := strings.Replace(tok, prefix, prefix+`\r\n`, 1)
		_, _, err := runCLI(t, tampered)
		if err == nil || !strings.Contains(err.Error(), member) {
			t.Errorf("%s with CR/LF: err = %v, want a refusal naming it", member, err)
		}
	}
}

// TestJSONSer_AuditL4 pins the JSON Serialization polish of audit finding L4.
func TestJSONSer_AuditL4(t *testing.T) {
	rsaKey := generateRSAKey(t)
	hmacKey := []byte("0123456789abcdef0123456789abcdef")

	t.Run("a: typ application/jwt is held to the JWT rules", func(t *testing.T) {
		tok := signCompactRawJWS(t, map[string]any{"alg": "HS256", "typ": "application/jwt"}, []byte("not json"), jwt.SigningMethodHS256, hmacKey)
		if _, _, err := runCLI(t, tok); err == nil {
			t.Fatal("a token typed application/jwt with a non-JSON payload must not decode as a raw JWS")
		}
	})

	t.Run("b: a raw JWS payload is not called decrypted", func(t *testing.T) {
		tok := signCompactRawJWS(t, map[string]any{"alg": "HS256"}, []byte("not json"), jwt.SigningMethodHS256, hmacKey)
		_, _, err := runCLI(t, "--claim", "sub", tok)
		if err == nil || err.Error() != reasonJWSNotClaimSet {
			t.Fatalf("err = %v, want %q", err, reasonJWSNotClaimSet)
		}
	})

	t.Run("d: an explicitly empty protected header is kept in --json", func(t *testing.T) {
		tok := makeFlattenedJWSJSON(t, map[string]any{}, map[string]any{"alg": "HS256"}, []byte(`{"sub":"x"}`), jwt.SigningMethodHS256, hmacKey)
		out, _, err := runCLI(t, "--json", tok)
		if err != nil {
			t.Fatal(err)
		}
		if out = compactJSONText(t, out); !strings.Contains(out, `"protectedHeader":{}`) {
			t.Errorf("--json dropped the empty protected header: %s", out)
		}
	})

	k1, k2 := generateRSAKey(t), generateDistinctRSAKey(t)
	multi := encryptMultiJWEJSON(t, []jose.Recipient{
		{Algorithm: jose.RSA_OAEP_256, Key: &k1.PublicKey, KeyID: "enc-1"},
		{Algorithm: jose.RSA_OAEP_256, Key: &k2.PublicKey, KeyID: "enc-2"},
	}, []byte(`{"sub":"x"}`), nil)

	t.Run("e: a multi-recipient JWE has no single encrypted key size", func(t *testing.T) {
		out, _, err := runCLI(t, "--json", multi)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := decodeJSON([]byte(out), &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["encrypted"].(map[string]any)["encryptedKeyBytes"]; ok {
			t.Errorf("encrypted.encryptedKeyBytes reported for a multi-recipient JWE: %s", out)
		}
		compact := encryptJWE(t, rsaKey, []byte(`{"sub":"x"}`))
		out, _, _ = runCLI(t, "--json", compact)
		if out = compactJSONText(t, out); !strings.Contains(out, `"encryptedKeyBytes":256`) {
			t.Errorf("a compact JWE must still report its encrypted key size: %s", out)
		}
	})

	t.Run("f: --header prints the JOSE header of a JWE JSON", func(t *testing.T) {
		out, _, err := runCLI(t, "--header", "--json", multi)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(out, "[") || !strings.Contains(out, `"kid":"enc-1"`) || !strings.Contains(out, `"kid":"enc-2"`) || strings.Count(out, `"enc":"A256GCM"`) != 2 {
			t.Errorf("undecrypted multi-recipient --header = %s, want one merged header per recipient", out)
		}
		out, _, err = runCLI(t, "--header", "--json", "--key", writeKeyFile(t, k2), multi)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(out, "[") || !strings.Contains(out, `"kid":"enc-2"`) || !strings.Contains(out, `"enc":"A256GCM"`) {
			t.Errorf("decrypted --header = %s, want the decrypting recipient's merged header", out)
		}
	})

	t.Run("c: x5c outside the protected header is shown", func(t *testing.T) {
		chain := newTestCertChain(t, "leaf.example")
		x5c, err := json.Marshal(chain.x5c())
		if err != nil {
			t.Fatal(err)
		}
		withShared := strings.Replace(multi, `"recipients":`, `"unprotected":{"x5c":`+string(x5c)+`},"recipients":`, 1)
		out, _, err := runCLI(t, "--color=never", withShared)
		if err != nil {
			t.Fatal(err)
		}
		assertOutputContains(t, out, "Shared Unprotected Header", "Certificates", "CN=leaf.example")
		jsonOut, _, _ := runCLI(t, "--json", withShared)
		if jsonOut = compactJSONText(t, jsonOut); !strings.Contains(jsonOut, `"certificates":[`) {
			t.Errorf("--json omitted certificates from the shared unprotected header: %s", jsonOut)
		}

		withRecipient := strings.Replace(multi, `"kid":"enc-2"`, `"kid":"enc-2","x5c":`+string(x5c), 1)
		out, _, err = runCLI(t, "--color=never", withRecipient)
		if err != nil {
			t.Fatal(err)
		}
		assertOutputContains(t, out, "Recipients", "Certificates", "CN=leaf.example")
	})
}

func compactJSONText(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		t.Fatalf("compacting %q: %v", s, err)
	}
	return buf.String()
}
