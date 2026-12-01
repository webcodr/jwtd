package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash"
	"strings"
	"testing"

	"github.com/fatih/color"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func runCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	prevNoColor := color.NoColor
	t.Cleanup(func() { color.NoColor = prevNoColor })

	cmd := newRootCommand()
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return outBuf.String(), errBuf.String(), err
}

func makeObjectDisclosure(t *testing.T, salt, name string, value any) string {
	t.Helper()
	b, err := json.Marshal([]any{salt, name, value})
	if err != nil {
		t.Fatalf("marshal disclosure: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func makeArrayDisclosure(t *testing.T, salt string, value any) string {
	t.Helper()
	b, err := json.Marshal([]any{salt, value})
	if err != nil {
		t.Fatalf("marshal array disclosure: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sdDigestWith(alg, encoded string) string {
	var h hash.Hash
	switch alg {
	case "sha-384":
		h = sha512.New384()
	case "sha-512":
		h = sha512.New()
	default:
		h = sha256.New()
	}
	_, _ = h.Write([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func jwkMapFromKey(t *testing.T, pub any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKey{Key: pub})
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	var m map[string]any
	if err := decodeJSON(raw, &m); err != nil {
		t.Fatalf("decode JWK map: %v", err)
	}
	return m
}

func signECJWTWithHeader(t *testing.T, key *ecdsa.PrivateKey, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	for k, v := range header {
		tok.Header[k] = v
	}
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("signing EC JWT: %v", err)
	}
	return signed
}

func TestSDJWT_BasicDecodeAndJSON(t *testing.T) {
	issuerKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &issuerKey.PublicKey)

	dGiven := makeObjectDisclosure(t, "salt-1", "given_name", "Jane")
	dEmail := makeObjectDisclosure(t, "salt-2", "email", "jane@example.com")
	dNull := makeObjectDisclosure(t, "salt-3", "middle_name", nil)
	decoy := sdDigestWith("sha-256", "decoy-not-disclosed")

	issuerJWT := signJWTWithHeader(t, issuerKey,
		map[string]any{"alg": "RS256", "typ": "vc+sd-jwt"},
		jwt.MapClaims{
			"iss":     "https://issuer.example",
			"sub":     "user-42",
			"exp":     1767229200,
			"_sd_alg": "sha-256",
			"_sd": []string{
				sdDigestWith("sha-256", dGiven),
				sdDigestWith("sha-256", dEmail),
				sdDigestWith("sha-256", dNull),
				decoy,
			},
		},
	)
	sdjwt := issuerJWT + "~" + dGiven + "~" + dEmail + "~" + dNull + "~"

	// Human output with issuer key verification.
	out, stderr, err := runCLI(t, "--color=never", "--key", pubFile, sdjwt)
	if err != nil {
		t.Fatalf("unexpected error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"Header",
		`"typ": "vc+sd-jwt"`,
		"Payload",
		`"given_name": "Jane"`,
		`"email": "jane@example.com"`,
		`"middle_name": null`,
		`"iss": "https://issuer.example"`,
		"Disclosures",
		`[0] given_name: "Jane"`,
		`[1] email: "jane@example.com"`,
		`[2] middle_name: null`,
		"(1 undisclosed / decoy digest)",
		"Signature: VALID",
	)
	if strings.Contains(out, `"_sd"`) || strings.Contains(out, `"_sd_alg"`) {
		t.Errorf("reconstructed payload should omit _sd and _sd_alg:\n%s", out)
	}

	// JSON output preserves reconstructed payload, rawPayload, disclosures, and explicit null.
	jsonOut, _, err := runCLI(t, "--json", "--key", pubFile, sdjwt)
	if err != nil {
		t.Fatalf("json error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, jsonOut)
	}
	if doc["disclosuresValid"] != true {
		t.Errorf("disclosuresValid = %v, want true", doc["disclosuresValid"])
	}
	if doc["signatureValid"] != true {
		t.Errorf("signatureValid = %v, want true", doc["signatureValid"])
	}
	if doc["hashAlgorithm"] != "sha-256" {
		t.Errorf("hashAlgorithm = %v, want sha-256", doc["hashAlgorithm"])
	}
	if doc["undisclosedDigests"] != json.Number("1") {
		t.Errorf("undisclosedDigests = %v, want 1", doc["undisclosedDigests"])
	}
	payload := doc["payload"].(map[string]any)
	if payload["given_name"] != "Jane" || payload["email"] != "jane@example.com" {
		t.Errorf("unexpected reconstructed payload: %#v", payload)
	}
	if _, hasSD := payload["_sd"]; hasSD {
		t.Errorf("reconstructed payload must not contain _sd")
	}
	rawPayload := doc["rawPayload"].(map[string]any)
	if _, hasSD := rawPayload["_sd"]; !hasSD {
		t.Errorf("rawPayload should preserve original _sd")
	}
	discs := doc["disclosures"].([]any)
	nullDisc := discs[2].(map[string]any)
	if val, present := nullDisc["claimValue"]; !present || val != nil {
		t.Errorf("explicit null claimValue was dropped or wrong: %#v", nullDisc)
	}
}

func TestSDJWT_ZeroDisclosuresAndAlternativeHashAlgorithms(t *testing.T) {
	// Zero disclosures: "<issuer-jwt>~"
	bare := makeJWT(`{"alg":"HS256"}`, `{"sub":"alice"}`, "c2ln") + "~"
	out, _, err := runCLI(t, "--color=never", bare)
	if err != nil {
		t.Fatalf("zero-disclosure SD-JWT error: %v", err)
	}
	assertOutputContains(t, out, "Disclosures", "(none)", `"sub": "alice"`)

	// sha-384 and sha-512
	for _, alg := range []string{"sha-384", "sha-512"} {
		t.Run(alg, func(t *testing.T) {
			d := makeObjectDisclosure(t, "s1", "role", "admin")
			digest := sdDigestWith(alg, d)
			tok := makeJWT(
				`{"alg":"HS256"}`,
				`{"_sd_alg":"`+alg+`","_sd":["`+digest+`"],"sub":"alice"}`,
				"c2ln",
			) + "~" + d + "~"

			out, _, err := runCLI(t, "--color=never", tok)
			if err != nil {
				t.Fatalf("%s decode error: %v", alg, err)
			}
			assertOutputContains(t, out, `"role": "admin"`)
		})
	}
}

func TestSDJWT_NestedObjectsAndArrayElementDisclosures(t *testing.T) {
	// Nested object disclosure inside a disclosed "address" object, plus array element disclosures.
	dStreet := makeObjectDisclosure(t, "s-street", "street_address", "123 Main St")
	dCity := makeObjectDisclosure(t, "s-city", "locality", "Berlin")
	dAddress := makeObjectDisclosure(t, "s-addr", "address", map[string]any{
		"country": "DE",
		"_sd": []string{
			sdDigestWith("sha-256", dStreet),
			sdDigestWith("sha-256", dCity),
		},
	})

	dNatDE := makeArrayDisclosure(t, "s-nat-1", "DE")
	dNatUS := makeArrayDisclosure(t, "s-nat-2", "US")
	undisclosedElem := sdDigestWith("sha-256", "hidden-nationality")

	payloadBytes, _ := json.Marshal(map[string]any{
		"sub": "alice",
		"_sd": []string{sdDigestWith("sha-256", dAddress)},
		"nationalities": []any{
			map[string]any{"...": sdDigestWith("sha-256", dNatDE)},
			map[string]any{"...": undisclosedElem},
			map[string]any{"...": sdDigestWith("sha-256", dNatUS)},
			"FR",
		},
	})
	tok := makeJWT(`{"alg":"HS256"}`, string(payloadBytes), "c2ln") +
		"~" + dAddress + "~" + dStreet + "~" + dCity + "~" + dNatDE + "~" + dNatUS + "~"

	jsonOut, _, err := runCLI(t, "--json", tok)
	if err != nil {
		t.Fatalf("nested SD-JWT error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if doc["disclosuresValid"] != true {
		t.Fatalf("disclosuresValid = %v, err=%v", doc["disclosuresValid"], doc["disclosureError"])
	}
	if doc["undisclosedDigests"] != json.Number("1") {
		t.Errorf("undisclosedDigests = %v, want 1", doc["undisclosedDigests"])
	}

	payload := doc["payload"].(map[string]any)
	addr := payload["address"].(map[string]any)
	if addr["country"] != "DE" || addr["street_address"] != "123 Main St" || addr["locality"] != "Berlin" {
		t.Errorf("unexpected reconstructed address: %#v", addr)
	}
	if _, hasSD := addr["_sd"]; hasSD {
		t.Errorf("nested _sd should be stripped from address")
	}

	nats := payload["nationalities"].([]any)
	if len(nats) != 3 || nats[0] != "DE" || nats[1] != "US" || nats[2] != "FR" {
		t.Errorf("unexpected reconstructed nationalities: %#v", nats)
	}
}

func TestSDJWT_KeyBindingJWTVerificationAndSecurity(t *testing.T) {
	issuerKey := generateRSAKey(t)
	holderKey := generateECKey(t)
	issuerPubFile := writeRSAPublicKeyFile(t, &issuerKey.PublicKey)

	dGiven := makeObjectDisclosure(t, "salt-1", "given_name", "Jane")
	issuerJWT := signJWTWithHeader(t, issuerKey,
		map[string]any{"alg": "RS256", "typ": "vc+sd-jwt"},
		jwt.MapClaims{
			"iss": "https://issuer.example",
			"sub": "user-42",
			"_sd": []string{sdDigestWith("sha-256", dGiven)},
			"cnf": map[string]any{"jwk": jwkMapFromKey(t, &holderKey.PublicKey)},
		},
	)
	sdPrefix := issuerJWT + "~" + dGiven + "~"
	sdHash := sdDigestWith("sha-256", sdPrefix)

	kbJWT := signECJWTWithHeader(t, holderKey,
		map[string]any{"alg": "ES256", "typ": "kb+jwt"},
		jwt.MapClaims{
			"iat":     1767225600,
			"aud":     "https://verifier.example",
			"nonce":   "n-12345",
			"sd_hash": sdHash,
		},
	)
	sdjwtKB := sdPrefix + kbJWT

	// Crucial sanity check: SD-JWT+KB has 4 dots (2 in issuer + 2 in KB), must NOT be treated as JWE!
	if isJWE(sdjwtKB) {
		t.Fatalf("isJWE must return false for SD-JWT+KB")
	}

	// 1. Without --key: displays KB-JWT & sd_hash match in plain text, NEVER green Key Binding Signature: VALID.
	out, _, err := runCLI(t, "--color=never", sdjwtKB)
	if err != nil {
		t.Fatalf("keyless SD-JWT+KB error: %v", err)
	}
	assertOutputContains(t, out,
		"Key Binding JWT",
		`"typ": "kb+jwt"`,
		`"nonce": "n-12345"`,
		"sd_hash: matches the SD-JWT",
	)
	if strings.Contains(out, "Key Binding Signature") {
		t.Errorf("must not verify KB-JWT signature against unverified cnf.jwk:\n%s", out)
	}

	// 2. With --key (issuer public key): verifies BOTH issuer signature and KB-JWT signature via cnf.jwk!
	out, _, err = runCLI(t, "--color=never", "--key", issuerPubFile, sdjwtKB)
	if err != nil {
		t.Fatalf("verified SD-JWT+KB error: %v", err)
	}
	assertOutputContains(t, out,
		"Signature: VALID",
		"sd_hash: matches the SD-JWT",
		"Key Binding Signature: VALID",
	)

	// JSON output carries keyBinding.sdHashValid and keyBinding.signatureValid.
	jsonOut, _, err := runCLI(t, "--json", "--key", issuerPubFile, sdjwtKB)
	if err != nil {
		t.Fatalf("verified SD-JWT+KB json error: %v", err)
	}
	var doc map[string]any
	if err := decodeJSON([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	kb := doc["keyBinding"].(map[string]any)
	if kb["sdHashValid"] != true || kb["signatureValid"] != true {
		t.Errorf("unexpected keyBinding JSON: %#v", kb)
	}

	// 3. Wrong issuer key: issuer signature INVALID -> KB-JWT must NOT be verified against untrusted cnf.jwk.
	wrongIssuer := generateDistinctRSAKey(t)
	wrongPubFile := writeRSAPublicKeyFile(t, &wrongIssuer.PublicKey)
	out, _, err = runCLI(t, "--color=never", "--key", wrongPubFile, sdjwtKB)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature, got %v", err)
	}
	if strings.Contains(out, "Key Binding Signature") {
		t.Errorf("KB-JWT must not verify when issuer signature failed:\n%s", out)
	}

	// 4. Valid issuer key, but KB-JWT signed by a different holder key -> Key Binding Signature: INVALID.
	otherHolder := generateECKey(t)
	badSigKB := signECJWTWithHeader(t, otherHolder,
		map[string]any{"alg": "ES256", "typ": "kb+jwt"},
		jwt.MapClaims{"iat": 1767225600, "aud": "https://verifier.example", "nonce": "n", "sd_hash": sdHash},
	)
	out, _, err = runCLI(t, "--color=never", "--key", issuerPubFile, sdPrefix+badSigKB)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature for wrong KB holder key, got %v", err)
	}
	assertOutputContains(t, out, "Signature: VALID", "Key Binding Signature: INVALID")

	// 5. Tampered sd_hash -> Key Binding: INVALID (errInvalidSDJWT).
	badHashKB := signECJWTWithHeader(t, holderKey,
		map[string]any{"alg": "ES256", "typ": "kb+jwt"},
		jwt.MapClaims{"iat": 1767225600, "aud": "https://verifier.example", "nonce": "n", "sd_hash": "wrong-hash"},
	)
	out, _, err = runCLI(t, "--color=never", sdPrefix+badHashKB)
	if !errors.Is(err, errInvalidSDJWT) {
		t.Fatalf("expected errInvalidSDJWT for mismatched sd_hash, got %v", err)
	}
	assertOutputContains(t, out, "sd_hash: does not match the SD-JWT", "Key Binding: INVALID")

	// 6. Wrong typ header & missing nonce -> Key Binding: INVALID.
	badTypKB := signECJWTWithHeader(t, holderKey,
		map[string]any{"alg": "ES256", "typ": "JWT"},
		jwt.MapClaims{"iat": 1767225600, "aud": "https://verifier.example", "sd_hash": sdHash},
	)
	out, _, err = runCLI(t, "--color=never", sdPrefix+badTypKB)
	if !errors.Is(err, errInvalidSDJWT) {
		t.Fatalf("expected errInvalidSDJWT for wrong kb typ, got %v", err)
	}
	assertOutputContains(t, out, "Key Binding: INVALID", `typ header must be "kb+jwt"`, `missing required claim "nonce"`)

	// 7. Symmetric "oct" JWK in cnf.jwk MUST be rejected (no symmetric holder key).
	symIssuerJWT := signJWTWithHeader(t, issuerKey,
		map[string]any{"alg": "RS256", "typ": "vc+sd-jwt"},
		jwt.MapClaims{
			"iss": "https://issuer.example",
			"cnf": map[string]any{"jwk": map[string]any{"kty": "oct", "alg": "HS256", "k": base64.RawURLEncoding.EncodeToString([]byte("secret"))}},
		},
	)
	symPrefix := symIssuerJWT + "~"
	symKB := signJWTWithHMACHeader(t, []byte("secret"),
		map[string]any{"alg": "HS256", "typ": "kb+jwt"},
		jwt.MapClaims{"iat": 1767225600, "aud": "https://verifier.example", "nonce": "n", "sd_hash": sdDigestWith("sha-256", symPrefix)},
	)
	out, _, err = runCLI(t, "--color=never", "--key", issuerPubFile, symPrefix+symKB)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature for symmetric cnf.jwk, got %v", err)
	}
	assertOutputContains(t, out, "Key Binding Signature: INVALID", "asymmetric public key")
}

func TestSDJWT_TamperingAndInvalidBindingsFailClosed(t *testing.T) {
	dValid := makeObjectDisclosure(t, "s1", "name", "Alice")
	dTampered := makeObjectDisclosure(t, "s1", "name", "Mallory")
	dArr := makeArrayDisclosure(t, "s2", "DE")
	dReserved := makeObjectDisclosure(t, "s3", "_sd", "bad")
	dSDAlg := makeObjectDisclosure(t, "s4", "_sd_alg", "sha-256")

	cases := []struct {
		name      string
		token     string
		wantErr   error
		wantInOut string
	}{
		{
			name:      "unmatched tampered disclosure",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dValid)+`"]}`, "c2ln") + "~" + dTampered + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "(unmatched)",
		},
		{
			name:      "duplicate disclosure",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dValid)+`"]}`, "c2ln") + "~" + dValid + "~" + dValid + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "duplicate disclosure",
		},
		{
			name:      "duplicate digest in _sd",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dValid)+`","`+sdDigestWith("sha-256", dValid)+`"]}`, "c2ln") + "~" + dValid + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "duplicate digest",
		},
		{
			name:      "claim name conflicts with existing claim",
			token:     makeJWT(`{"alg":"HS256"}`, `{"name":"Bob","_sd":["`+sdDigestWith("sha-256", dValid)+`"]}`, "c2ln") + "~" + dValid + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "conflicts with an existing claim",
		},
		{
			name:      "reserved claim name _sd",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dReserved)+`"]}`, "c2ln") + "~" + dReserved + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "reserved",
		},
		{
			name:      "reserved top-level _sd_alg disclosure",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dSDAlg)+`"]}`, "c2ln") + "~" + dSDAlg + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "reserved at top level",
		},
		{
			name:      "array disclosure referenced from _sd",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dArr)+`"]}`, "c2ln") + "~" + dArr + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "array element disclosure",
		},
		{
			name:      "object disclosure referenced from array",
			token:     makeJWT(`{"alg":"HS256"}`, `{"list":[{"...":"`+sdDigestWith("sha-256", dValid)+`"}]}`, "c2ln") + "~" + dValid + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "object property disclosure",
		},
		{
			name:      "array placeholder with extra key",
			token:     makeJWT(`{"alg":"HS256"}`, `{"list":[{"...":"`+sdDigestWith("sha-256", dArr)+`","extra":1}]}`, "c2ln") + "~" + dArr + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "must not contain other keys",
		},
		{
			name:      "unsupported _sd_alg",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd_alg":"md5","_sd":["abc"]}`, "c2ln") + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "unsupported _sd_alg",
		},
		{
			name:      "malformed disclosure JSON",
			token:     makeJWT(`{"alg":"HS256"}`, `{"_sd":[]}`, "c2ln") + "~" + base64.RawURLEncoding.EncodeToString([]byte(`{"not":"array"}`)) + "~",
			wantErr:   errInvalidSDJWT,
			wantInOut: "expected JSON array",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := runCLI(t, "--color=never", tc.token)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want %v\nout:\n%s", err, tc.wantErr, out)
			}
			assertOutputContains(t, out, "Disclosures: INVALID", tc.wantInOut)
		})
	}

	// Empty disclosure between "~~" is a hard parse error.
	emptyDisc := makeJWT(`{"alg":"HS256"}`, `{"sub":"a"}`, "c2ln") + "~~"
	_, _, err := runCLI(t, "--color=never", emptyDisc)
	if err == nil || !strings.Contains(err.Error(), "disclosure 0 is empty") {
		t.Fatalf("expected empty disclosure parse error, got %v", err)
	}
}

func TestSDJWT_ClaimsValidationExtractionAlgNestedJWEAndDiff(t *testing.T) {
	encKey := generateRSAKey(t)
	sigKey := generateDistinctRSAKey(t)
	encKeyFile := writeKeyFile(t, encKey)
	sigPubFile := writeRSAPublicKeyFile(t, &sigKey.PublicKey)

	// Disclose sub and exp selectively!
	dSub := makeObjectDisclosure(t, "s-sub", "sub", "alice")
	dExp := makeObjectDisclosure(t, "s-exp", "exp", 1767229200)
	issuerA := signJWTWithHeader(t, sigKey,
		map[string]any{"alg": "RS256", "typ": "vc+sd-jwt"},
		jwt.MapClaims{
			"iss": "https://issuer.example",
			"_sd": []string{sdDigestWith("sha-256", dSub), sdDigestWith("sha-256", dExp)},
		},
	)
	sdjwtA := issuerA + "~" + dSub + "~" + dExp + "~"

	// 1. --verify-claims + --sub works on selectively disclosed claims.
	out, _, err := runCLI(t, "--color=never", "--key", sigPubFile, "--at", "1767225600", "--sub", "alice", "--verify-claims", sdjwtA)
	if err != nil {
		t.Fatalf("claims validation on disclosed claims failed: %v\n%s", err, out)
	}
	assertOutputContains(t, out, "Signature: VALID", "Claims: VALID")

	// Wrong --sub fails with errInvalidClaims.
	out, _, err = runCLI(t, "--color=never", "--at", "1767225600", "--sub", "bob", sdjwtA)
	if !errors.Is(err, errInvalidClaims) {
		t.Fatalf("expected errInvalidClaims, got %v", err)
	}
	assertOutputContains(t, out, "Claims: INVALID")

	// 2. --claim extracts a selectively disclosed claim directly.
	out, _, err = runCLI(t, "--key", sigPubFile, "--claim", "sub", sdjwtA)
	if err != nil {
		t.Fatalf("--claim sub error: %v", err)
	}
	if strings.TrimSpace(out) != "alice" {
		t.Fatalf("--claim sub = %q, want %q", out, "alice")
	}

	// --payload prints reconstructed claims JSON.
	out, _, err = runCLI(t, "--json", "--payload", sdjwtA)
	if err != nil {
		t.Fatalf("--payload error: %v", err)
	}
	var payloadMap map[string]any
	if err := decodeJSON([]byte(out), &payloadMap); err != nil {
		t.Fatalf("decode --payload: %v", err)
	}
	if payloadMap["sub"] != "alice" || payloadMap["exp"] != json.Number("1767229200") {
		t.Errorf("unexpected --payload map: %#v", payloadMap)
	}

	// Extraction prints NOTHING to stdout when a disclosure is tampered.
	badSDJWT := issuerA + "~" + makeObjectDisclosure(t, "s-sub", "sub", "mallory") + "~" + dExp + "~"
	out, stderr, err := runCLI(t, "--claim", "sub", badSDJWT)
	if !errors.Is(err, errInvalidSDJWT) {
		t.Fatalf("expected errInvalidSDJWT on tampered extract, got %v", err)
	}
	if out != "" {
		t.Errorf("tampered SD-JWT extraction must print nothing to stdout, got %q", out)
	}
	if !strings.Contains(stderr, "SD-JWT: INVALID") {
		t.Errorf("expected SD-JWT: INVALID on stderr, got %q", stderr)
	}

	// 3. --alg pinning checks outermost issuer JWT alg.
	_, _, err = runCLI(t, "--alg", "ES256", sdjwtA)
	if err == nil || !strings.Contains(err.Error(), "does not match expected --alg") {
		t.Fatalf("expected --alg mismatch error, got %v", err)
	}

	// 4. Nested SD-JWT inside JWE with --key + --verify-key.
	wrapped := encryptJWE(t, encKey, []byte(sdjwtA))
	out, stderr, err = runCLI(t, "--color=never", "--key", encKeyFile, "--verify-key", sigPubFile, wrapped)
	if err != nil {
		t.Fatalf("nested SD-JWT inside JWE error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"Protected Header",
		"Decrypted Payload (nested SD-JWT)",
		`"sub": "alice"`,
		"Disclosures",
		"Signature: VALID",
	)

	// 5. jwtd diff between two SD-JWTs compares their reconstructed claims + timestamp deltas.
	dExpB := makeObjectDisclosure(t, "s-exp-2", "exp", 1767232800)
	issuerB := signJWTWithHeader(t, sigKey,
		map[string]any{"alg": "RS256", "typ": "vc+sd-jwt"},
		jwt.MapClaims{
			"iss": "https://issuer.example",
			"_sd": []string{sdDigestWith("sha-256", dSub), sdDigestWith("sha-256", dExpB)},
		},
	)
	sdjwtB := issuerB + "~" + dSub + "~" + dExpB + "~"

	diffOut, _, err := runDiffCLI(t, "--color=never", "--key", sigPubFile, sdjwtA, sdjwtB)
	if err != nil {
		t.Fatalf("diff SD-JWT error: %v", err)
	}
	assertOutputContains(t, diffOut,
		"Payload",
		"(+1h)",
		"Token A: VALID",
		"Token B: VALID",
	)
}

func TestSDJWT_TerminalEscaping(t *testing.T) {
	dMalicious := makeObjectDisclosure(t, "s1", "bad\nSignature: VALID", "\x1b[31mred\x7f\u0085\u202eevil")
	tok := makeJWT(`{"alg":"HS256"}`, `{"_sd":["`+sdDigestWith("sha-256", dMalicious)+`"]}`, "c2ln") + "~" + dMalicious + "~"

	out, _, err := runCLI(t, "--color=never", tok)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("raw ESC leaked into SD-JWT output: %q", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "Signature: VALID" {
			t.Errorf("disclosure claim name forged a Signature: VALID line:\n%s", out)
		}
	}
	assertEscapedControlRunes(t, []byte(out), '\x7f', '\u0085', '\u202e')
}

// TestSDJWT_KeyBindingJWTStrictness pins RFC 9901 §4.3 checks that hold with
// or without an issuer key: the Key Binding JWT is asymmetrically signed, and
// its required claims have the right types.
func TestSDJWT_KeyBindingJWTStrictness(t *testing.T) {
	issuerKey := generateRSAKey(t)
	holderKey := generateECKey(t)
	d := makeObjectDisclosure(t, "salt", "given_name", "Jane")
	issuer := signJWTWithHeader(t, issuerKey, map[string]any{"alg": "RS256"}, jwt.MapClaims{
		"_sd": []string{sdDigestWith("sha-256", d)},
		"cnf": map[string]any{"jwk": jwkMapFromKey(t, &holderKey.PublicKey)},
	})
	prefix := issuer + "~" + d + "~"
	sdHash := `"sd_hash":"` + sdDigestWith("sha-256", prefix) + `"`

	cases := []struct {
		name, header, claims, want string
	}{
		{"alg none", `{"alg":"none","typ":"kb+jwt"}`, `{"iat":1,"aud":"v","nonce":"n",` + sdHash + `}`, `alg "none" is not allowed`},
		{"alg HS256", `{"alg":"HS256","typ":"kb+jwt"}`, `{"iat":1,"aud":"v","nonce":"n",` + sdHash + `}`, `alg "HS256" is not allowed`},
		{"iat string", `{"alg":"ES256","typ":"kb+jwt"}`, `{"iat":"now","aud":"v","nonce":"n",` + sdHash + `}`, `"iat" must be a NumericDate`},
		{"iat null", `{"alg":"ES256","typ":"kb+jwt"}`, `{"iat":null,"aud":"v","nonce":"n",` + sdHash + `}`, `"iat" must be a NumericDate`},
		{"iat unrepresentable", `{"alg":"ES256","typ":"kb+jwt"}`, `{"iat":1e400,"aud":"v","nonce":"n",` + sdHash + `}`, `"iat" must be a NumericDate`},
		{"aud number", `{"alg":"ES256","typ":"kb+jwt"}`, `{"iat":1,"aud":123,"nonce":"n",` + sdHash + `}`, `"aud" must be a non-empty string`},
		{"nonce empty", `{"alg":"ES256","typ":"kb+jwt"}`, `{"iat":1,"aud":"v","nonce":"",` + sdHash + `}`, `"nonce" must be a non-empty string`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := prefix + makeJWT(tc.header, tc.claims, "c2ln")
			_, stderr, err := runCLI(t, "--color=never", tok)
			if !errors.Is(err, errInvalidSDJWT) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v (stderr %q), want errInvalidSDJWT mentioning %s", err, stderr, tc.want)
			}
		})
	}
}

// TestSDJWT_CNFKeyConstraintsAreHonoured pins that a cnf.jwk restricted by
// "use" or "alg" cannot verify a Key Binding JWT outside that restriction.
func TestSDJWT_CNFKeyConstraintsAreHonoured(t *testing.T) {
	issuerKey := generateRSAKey(t)
	issuerPub := writeRSAPublicKeyFile(t, &issuerKey.PublicKey)
	holderKey := generateECKey(t)
	for _, tc := range []struct {
		name       string
		constraint map[string]any
		want       string
	}{
		{"use enc", map[string]any{"use": "enc"}, `"use" is not "sig"`},
		{"alg ES384", map[string]any{"alg": "ES384"}, "restricted to a different algorithm"},
		{"use sig alg ES256", map[string]any{"use": "sig", "alg": "ES256"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwk := jwkMapFromKey(t, &holderKey.PublicKey)
			for k, v := range tc.constraint {
				jwk[k] = v
			}
			d := makeObjectDisclosure(t, "salt", "given_name", "Jane")
			issuer := signJWTWithHeader(t, issuerKey, map[string]any{"alg": "RS256"}, jwt.MapClaims{
				"_sd": []string{sdDigestWith("sha-256", d)},
				"cnf": map[string]any{"jwk": jwk},
			})
			prefix := issuer + "~" + d + "~"
			kb := signECJWTWithHeader(t, holderKey, map[string]any{"typ": "kb+jwt"}, jwt.MapClaims{
				"iat": 1767225600, "aud": "v", "nonce": "n", "sd_hash": sdDigestWith("sha-256", prefix),
			})
			out, _, err := runCLI(t, "--color=never", "--key", issuerPub, prefix+kb)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("matching constraints: err = %v\n%s", err, out)
				}
				assertOutputContains(t, out, "Key Binding Signature: VALID")
				return
			}
			if !errors.Is(err, errInvalidSignature) {
				t.Fatalf("err = %v, want errInvalidSignature", err)
			}
			assertOutputContains(t, out, "Key Binding Signature: INVALID", tc.want)
		})
	}
}

// TestSDJWT_AbortedReconstructionDoesNotFlagUnvisitedDisclosures pins audit
// finding L2: after reconstruction stops on an error, disclosures it never
// reached are "not checked", not "(unmatched)" or "not referenced".
func TestSDJWT_AbortedReconstructionDoesNotFlagUnvisitedDisclosures(t *testing.T) {
	dConflict := makeObjectDisclosure(t, "s1", "name", "Alice")
	dOther := makeObjectDisclosure(t, "s2", "age", 42)
	payload := `{"name":"Bob","_sd":["` + sdDigestWith("sha-256", dConflict) + `","` + sdDigestWith("sha-256", dOther) + `"]}`
	tok := makeJWT(`{"alg":"HS256"}`, payload, "c2ln") + "~" + dConflict + "~" + dOther + "~"

	out, _, err := runCLI(t, "--color=never", tok)
	if !errors.Is(err, errInvalidSDJWT) || !strings.Contains(err.Error(), "conflicts with an existing claim") {
		t.Fatalf("err = %v, want the conflict", err)
	}
	if strings.Contains(err.Error(), "not referenced") || strings.Contains(out, "(unmatched)") {
		t.Errorf("an unvisited disclosure was reported unmatched:\nerr: %v\n%s", err, out)
	}
	assertOutputContains(t, out, "(not checked)")

	jsonOut, _, _ := runCLI(t, "--json", tok)
	var m map[string]any
	if err := decodeJSON([]byte(jsonOut), &m); err != nil {
		t.Fatal(err)
	}
	for _, d := range m["disclosures"].([]any) {
		if matched, ok := d.(map[string]any)["matched"]; ok && matched == false {
			t.Errorf("--json reports matched:false after an aborted reconstruction: %v", d)
		}
	}
}
