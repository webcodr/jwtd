package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fatih/color"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func TestDecodeJWTJSON_NoKeyOmitsSignatureValid(t *testing.T) {
	token := makeJWT(`{"alg":"HS256"}`, `{"sub":"abc","exp":1516239022}`, "sig")

	out, err := decodeJWTJSONMap(t, token, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, present := out["signatureValid"]; present {
		t.Error("signatureValid must be absent when no key is supplied")
	}
	if out["signature"] != "sig" {
		t.Errorf("signature: expected raw segment %q, got %v", "sig", out["signature"])
	}
	payload, _ := out["payload"].(map[string]any)
	// exp must stay a raw numeric value, not the human RFC3339 rendering.
	if got, ok := payload["exp"].(json.Number); !ok || got.String() != "1516239022" {
		t.Errorf("exp must be the exact numeric claim, got %v (%T)", payload["exp"], payload["exp"])
	}
}

func TestDecodeJWTJSON_PreservesLargeIntegerExactly(t *testing.T) {
	// A value beyond float64's integer range must survive verbatim.
	token := makeJWT(`{"alg":"HS256"}`, `{"id":9007199254740993}`, "sig")

	out, err := decodeJWTJSONMap(t, token, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload, _ := out["payload"].(map[string]any)
	if got, _ := payload["id"].(json.Number); got.String() != "9007199254740993" {
		t.Errorf("large integer not preserved, got %v", payload["id"])
	}
}

func TestDecodeJWTJSON_ValidSignature(t *testing.T) {
	secret := []byte("a-random-looking-test-key-with-32b")
	token := signJWTWithHMAC(t, secret, jwt.MapClaims{"sub": "abc"})

	out, err := decodeJWTJSONMap(t, token, "raw:"+string(secret))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["signatureValid"] != true {
		t.Errorf("signatureValid: expected true, got %v", out["signatureValid"])
	}
}

func TestDecodeJWTJSON_InvalidSignatureStillEmitsJSONAndErrors(t *testing.T) {
	token := makeJWT(`{"alg":"HS256"}`, `{"sub":"abc"}`, "not-the-real-signature")

	out, err := decodeJWTJSONMap(t, token, "raw:wrong-secret")
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature, got %v", err)
	}
	// The JSON must still be emitted so consumers see the decoded token.
	if out["signatureValid"] != false {
		t.Errorf("signatureValid: expected false, got %v", out["signatureValid"])
	}
}

func TestDecodeJWEJSON_NoKeyReportsEncryptedSizes(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"secret":"value"}`))

	var buf bytes.Buffer
	if err := decodeJWEJSON(&buf, token, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if _, ok := out["protectedHeader"].(map[string]any); !ok {
		t.Error("protectedHeader missing from JWE JSON")
	}
	enc, ok := out["encrypted"].(map[string]any)
	if !ok {
		t.Fatal("encrypted metadata missing when no key is supplied")
	}
	if _, ok := enc["ciphertextBytes"]; !ok {
		t.Error("encrypted metadata missing ciphertextBytes")
	}
	if _, present := out["decryptedPayload"]; present {
		t.Error("decryptedPayload must be absent without a key")
	}
}

func TestDecodeJWEJSON_WithKeyDecryptsPayload(t *testing.T) {
	key := generateRSAKey(t)
	keyPath := writeKeyFile(t, key)
	token := encryptJWE(t, key, []byte(`{"secret":"value"}`))

	var buf bytes.Buffer
	if err := decodeJWEJSON(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	payload, ok := out["decryptedPayload"].(map[string]any)
	if !ok {
		t.Fatalf("decryptedPayload missing or not an object: %v", out["decryptedPayload"])
	}
	if payload["secret"] != "value" {
		t.Errorf("decrypted payload mismatch: %v", payload)
	}
	if _, present := out["encrypted"]; present {
		t.Error("encrypted metadata must be omitted once the payload is decrypted")
	}
}

// A JSON payload output must escape ESC so it cannot smuggle a terminal control
// sequence through when printed.
func TestDecodeJWTJSON_EscapesTerminalControls(t *testing.T) {
	// Build a claim whose value contains a real ESC byte, encoded as valid
	// JSON. Decoding yields the ESC byte in memory; the JSON output must
	// re-escape it rather than emit it raw where a terminal could act on it.
	payload, err := json.Marshal(map[string]string{"sub": string(rune(0x1b)) + "[31mred"})
	if err != nil {
		t.Fatalf("marshaling payload: %v", err)
	}
	token := makeJWT(`{"alg":"HS256"}`, string(payload), "sig")

	var buf bytes.Buffer
	if err := decodeJWTJSON(&buf, token, "", claimChecks{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bytes.ContainsRune(buf.Bytes(), 0x1b) {
		t.Error("raw ESC byte leaked into JSON output")
	}
	if !strings.Contains(buf.String(), "\\u001b") {
		t.Error("ESC should be encoded as the \\u001b escape")
	}
}

func TestApplyColorMode(t *testing.T) {
	// applyColorMode flips the fatih/color global; restore it so later tests
	// see the TTY-derived default rather than this test's last mutation.
	orig := color.NoColor
	t.Cleanup(func() { color.NoColor = orig })

	tests := []struct {
		name        string
		mode        string
		jsonOut     bool
		wantErr     bool
		wantNoColor bool
	}{
		{name: "always forces color on", mode: "always", wantNoColor: false},
		{name: "never disables color", mode: "never", wantNoColor: true},
		{name: "json forces color off regardless", mode: "always", jsonOut: true, wantNoColor: true},
		{name: "invalid value errors", mode: "bogus", wantErr: true},
		{name: "invalid value errors under json too", mode: "bogus", jsonOut: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := applyColorMode(tt.mode, tt.jsonOut)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error for invalid --color value")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if color.NoColor != tt.wantNoColor {
				t.Errorf("color.NoColor = %v, want %v", color.NoColor, tt.wantNoColor)
			}
		})
	}
}

// A decrypted payload that is the JSON literal null must still be reported: it
// is a nil interface, the one value omitempty would drop, which would leave the
// object with neither encrypted nor decryptedPayload.
func TestDecodeJWEJSON_NullDecryptedPayloadIsEmitted(t *testing.T) {
	key := generateRSAKey(t)
	keyPath := writeKeyFile(t, key)
	token := encryptJWE(t, key, []byte(`null`))

	var buf bytes.Buffer
	if err := decodeJWEJSON(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	payload, present := out["decryptedPayload"]
	if !present {
		t.Fatalf("decryptedPayload missing for a null plaintext: %s", buf.String())
	}
	if payload != nil {
		t.Errorf("decryptedPayload = %v, want null", payload)
	}
	if _, present := out["encrypted"]; present {
		t.Error("encrypted metadata must be omitted once the payload is decrypted")
	}
}

// base64URLLen measures a part arithmetically instead of decoding it, so it must
// answer exactly what a full decode would, for valid and invalid input alike.
func TestBase64URLLenMatchesDecode(t *testing.T) {
	inputs := []string{
		"",
		"A",
		"AA",
		"AAA",
		"AAAA",
		"AAAAA",
		"AAAAAA",
		"aGVsbG8",
		"aGVsbG8gd29ybGQ",
		"-_-_-_-_",
		"AA=",
		"AAA=",
		"AAAA====",
		"!!!invalid!!!",
		"AA+/",
		"AA\nAA",
		"AA\r\nAA",
		"\n",
		"AAA\n",
		"AA A",
		"AAAé",
		"AAAA\x00",
	}
	// Plus every one- and two-character string over a small alphabet, which
	// covers the remainder cases and the alphabet boundaries exhaustively.
	alphabet := "AZaz09-_+/=. \n\r\t\x00é"
	for _, a := range alphabet {
		inputs = append(inputs, string(a))
		for _, b := range alphabet {
			inputs = append(inputs, string(a)+string(b), "AA"+string(a)+string(b))
		}
	}

	for _, in := range inputs {
		want := -1
		if data, err := base64.RawURLEncoding.DecodeString(in); err == nil {
			want = len(data)
		}
		if got := base64URLLen(in); got != want {
			t.Errorf("base64URLLen(%q) = %d, want %d (full decode)", in, got, want)
		}
	}
}

func decodeLayerJSONMap(t *testing.T, token string, keys tokenKeys, checks claimChecks) (map[string]any, error) {
	t.Helper()
	l, err := openToken(token, keys)
	if err != nil {
		t.Fatalf("openToken: %v", err)
	}
	var buf bytes.Buffer
	err = decodeLayerJSON(&buf, l, checks)
	var out map[string]any
	if derr := json.Unmarshal(buf.Bytes(), &out); derr != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", derr, buf.String())
	}
	return out, err
}

func TestDecodeJWEJSON_Nested(t *testing.T) {
	token, recipientPath, issuerPub := signedThenEncrypted(t, jwt.MapClaims{"sub": "alice"})
	out, err := decodeLayerJSONMap(t, token, tokenKeys{decrypt: recipientPath, verify: issuerPub}, claimChecks{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	nested, ok := out["nested"].(map[string]any)
	if !ok {
		t.Fatalf("nested = %v, want an object", out["nested"])
	}
	if nested["signatureValid"] != true {
		t.Errorf("nested.signatureValid = %v, want true", nested["signatureValid"])
	}
	if payload, _ := nested["payload"].(map[string]any); payload["sub"] != "alice" {
		t.Errorf("nested.payload = %v, want sub alice", nested["payload"])
	}
	if s, _ := out["decryptedPayload"].(string); strings.Count(s, ".") != 2 {
		t.Errorf("decryptedPayload = %v, want the compact inner token unchanged", out["decryptedPayload"])
	}
	if _, present := nested["claimsValid"]; present {
		t.Errorf("claimsValid belongs on the top-level object only")
	}
}

func TestDecodeJWEJSON_NestedBadSignature(t *testing.T) {
	token, recipientPath, _ := signedThenEncrypted(t, jwt.MapClaims{"sub": "alice"})
	other := writeRSAPublicKeyFile(t, &generateDistinctRSAKey(t).PublicKey)
	out, err := decodeLayerJSONMap(t, token, tokenKeys{decrypt: recipientPath, verify: other}, claimChecks{})
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("err = %v, want errInvalidSignature from the inner token", err)
	}
	if nested, _ := out["nested"].(map[string]any); nested["signatureValid"] != false {
		t.Errorf("nested.signatureValid = %v, want false", nested["signatureValid"])
	}
}

func TestDecodeJWEJSON_ClaimsValid(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"x","aud":"other"}`))
	out, err := decodeLayerJSONMap(t, token, tokenKeys{decrypt: writeKeyFile(t, key)}, claimChecks{audience: "mine"})
	if !errors.Is(err, errInvalidClaims) {
		t.Fatalf("err = %v, want errInvalidClaims", err)
	}
	if out["claimsValid"] != false {
		t.Errorf("claimsValid = %v, want false", out["claimsValid"])
	}
}

func TestDecodeJWEJSON_ClaimsUnreachable(t *testing.T) {
	token := encryptJWE(t, generateRSAKey(t), []byte(`{"sub":"x"}`))
	out, err := decodeLayerJSONMap(t, token, tokenKeys{}, claimChecks{verify: true})
	if !errors.Is(err, errInvalidClaims) {
		t.Fatalf("err = %v, want errInvalidClaims", err)
	}
	if out["claimsValid"] != false {
		t.Errorf("claimsValid = %v, want false", out["claimsValid"])
	}
}

func TestDecodeJWTJSON_Certificates(t *testing.T) {
	chain := newTestCertChain(t, "leaf.example")
	sum := sha256.Sum256(chain.leafDER)
	token := signJWTWithHeader(t, chain.leafKey, map[string]any{
		"x5c":      chain.x5c(),
		"x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:]),
	}, jwt.MapClaims{"sub": "u1"})

	out, err := decodeJWTJSONMap(t, token, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	certs, ok := out["certificates"].([]any)
	if !ok || len(certs) != 2 {
		t.Fatalf("certificates = %v, want two entries", out["certificates"])
	}
	leaf := certs[0].(map[string]any)
	if leaf["subject"] != "CN=leaf.example,O=jwtd" || leaf["notAfter"] != "2026-01-01T00:00:00Z" || leaf["publicKey"] != "RSA 2048" {
		t.Errorf("leaf = %v", leaf)
	}
	if leaf["x5tS256Matches"] != true {
		t.Errorf("leaf.x5tS256Matches = %v, want true", leaf["x5tS256Matches"])
	}
	if _, present := certs[1].(map[string]any)["x5tS256Matches"]; present {
		t.Errorf("thumbprint matches belong on the leaf only")
	}

	plain, err := decodeJWTJSONMap(t, makeJWT(`{"alg":"HS256"}`, `{"sub":"u1"}`, "sig"), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, present := plain["certificates"]; present {
		t.Errorf("certificates must be omitted without x5c")
	}
}

func TestDecodeJWTJSON_CertificateEdgeCases(t *testing.T) {
	der, key := selfSignedCertDER(t, &x509.Certificate{
		DNSNames:  []string{"no-subject.example"},
		NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	out, err := decodeJWTJSONMap(t, signJWTWithHeader(t, key, map[string]any{"x5c": []any{base64.StdEncoding.EncodeToString(der)}}, jwt.MapClaims{"sub": "u1"}), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	leaf := out["certificates"].([]any)[0].(map[string]any)
	if _, ok := leaf["subject"]; !ok {
		t.Errorf("a decoded certificate must always carry subject, even when empty: %v", leaf)
	}

	out, err = decodeJWTJSONMap(t, signJWTWithHeader(t, key, map[string]any{"x5c": []any{}}, jwt.MapClaims{"sub": "u1"}), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	certs, ok := out["certificates"].([]any)
	if !ok || len(certs) != 1 || certs[0].(map[string]any)["error"] != "x5c is empty" {
		t.Errorf("certificates = %v, want the empty-x5c note in both modes", out["certificates"])
	}
}

// TestJSON_BinaryPayloadIsNotCorrupted: encoding/json replaces invalid UTF-8
// with U+FFFD, so bytes that are not text are emitted as base64url and marked.
func TestJSON_BinaryPayloadIsNotCorrupted(t *testing.T) {
	binary := []byte{0xff, 0xfe, 0x01}
	const encoded = "__4B"
	rsaKey := generateRSAKey(t)
	keyFile := writeKeyFile(t, rsaKey)
	secret := []byte("secret")
	header := map[string]any{"alg": "HS256"}
	decode := func(t *testing.T, args ...string) map[string]any {
		t.Helper()
		out, _, err := runCLI(t, append([]string{"--json"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := decodeJSON([]byte(out), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	for name, tt := range map[string]struct {
		args  []string
		field string
	}{
		"compact JWS": {[]string{signCompactRawJWS(t, header, binary, jwt.SigningMethodHS256, secret)}, "payload"},
		"JWS JSON":    {[]string{makeFlattenedJWSJSON(t, header, nil, binary, jwt.SigningMethodHS256, secret)}, "payload"},
		"JWE":         {[]string{"--key", keyFile, encryptJWE(t, rsaKey, binary)}, "decryptedPayload"},
		"JWE aad": {[]string{encryptMultiJWEJSON(t,
			[]jose.Recipient{{Algorithm: jose.RSA_OAEP_256, Key: &rsaKey.PublicKey}}, []byte("x"), binary)}, "aad"},
	} {
		t.Run(name, func(t *testing.T) {
			m := decode(t, tt.args...)
			if m[tt.field] != encoded || m[tt.field+"Encoding"] != "base64url" {
				t.Errorf("%s = %#v, encoding %#v; want %q as base64url", tt.field, m[tt.field], m[tt.field+"Encoding"], encoded)
			}
			if tt.field == "aad" {
				return
			}
			out, stderr, err := runCLI(t, append([]string{"--json", "--payload"}, tt.args...)...)
			if err != nil || out != `"`+encoded+`"`+"\n" || !strings.Contains(stderr, "base64url") {
				t.Errorf("--payload: out = %q, stderr = %q, err = %v", out, stderr, err)
			}
		})
	}

	t.Run("text is unchanged and unmarked", func(t *testing.T) {
		m := decode(t, signCompactRawJWS(t, header, []byte("h\u00e9llo"), jwt.SigningMethodHS256, secret))
		if _, marked := m["payloadEncoding"]; m["payload"] != "h\u00e9llo" || marked {
			t.Errorf("got %#v", m)
		}
	})

	t.Run("diff encodes both sides alike", func(t *testing.T) {
		a := signCompactRawJWS(t, header, binary, jwt.SigningMethodHS256, secret)
		b := signCompactRawJWS(t, header, []byte("text"), jwt.SigningMethodHS256, secret)
		out, _, err := runDiffCLI(t, "--json", a, b)
		if err != nil {
			t.Fatal(err)
		}
		raw := decodeDiffJSONOut(t, out)["rawPayload"].(map[string]any)
		if raw["old"] != encoded || raw["new"] != "dGV4dA" || raw["encoding"] != "base64url" {
			t.Errorf("rawPayload = %#v", raw)
		}
	})
}
