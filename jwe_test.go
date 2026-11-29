package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// --- isJWE -------------------------------------------------------------------

func TestIsJWE_FiveParts(t *testing.T) {
	if !isJWE("a.b.c.d.e") {
		t.Error("expected 5-part token to be detected as JWE")
	}
}

func TestIsJWE_ThreeParts(t *testing.T) {
	if isJWE("a.b.c") {
		t.Error("expected 3-part token to not be detected as JWE")
	}
}

func TestIsJWE_NoDots(t *testing.T) {
	if isJWE("abcdef") {
		t.Error("expected no-dot token to not be detected as JWE")
	}
}

// --- decodeAndPrintJWE -------------------------------------------------------

func TestDecodeAndPrintJWE_HeaderOnly(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"user1","name":"Jane"}`))

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	if !strings.Contains(plain, "Protected Header") {
		t.Error("output missing Protected Header label")
	}
	if !strings.Contains(plain, "RSA-OAEP-256") {
		t.Error("output missing algorithm RSA-OAEP-256")
	}
	if !strings.Contains(plain, "A256GCM") {
		t.Error("output missing content encryption A256GCM")
	}
	if !strings.Contains(plain, "Encrypted Content") {
		t.Error("output missing Encrypted Content section")
	}
	if !strings.Contains(plain, "Encrypted Key") {
		t.Error("output missing Encrypted Key info")
	}
	if !strings.Contains(plain, "bytes") {
		t.Error("output missing byte size info")
	}
	if !strings.Contains(plain, "--key") {
		t.Error("output missing hint to use --key flag")
	}
}

func TestDecodeAndPrintJWE_DisplaysCompleteProtectedHeader(t *testing.T) {
	key := generateRSAKey(t)
	_, derPath, _ := writeRSACertificateFiles(t, key)
	certificateDER, err := os.ReadFile(derPath)
	if err != nil {
		t.Fatalf("reading certificate: %v", err)
	}
	certificate := base64.StdEncoding.EncodeToString(certificateDER)
	custom := "custom-value\u009b\x7f\u061c\u202e\u2066"
	options := new(jose.EncrypterOptions).
		WithHeader(jose.HeaderKey("x5c"), []string{certificate}).
		WithHeader(jose.HeaderKey("custom"), custom).
		WithHeader(jose.HeaderKey("key\u200e"), "safe")
	encrypter, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &key.PublicKey},
		options,
	)
	if err != nil {
		t.Fatalf("creating encrypter: %v", err)
	}
	encrypted, err := encrypter.Encrypt([]byte(`{"sub":"test"}`))
	if err != nil {
		t.Fatalf("encrypting payload: %v", err)
	}
	token, err := encrypted.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWE: %v", err)
	}

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, ""); err != nil {
		t.Fatalf("decoding JWE: %v", err)
	}

	output := buf.Bytes()
	for _, want := range []string{`"x5c"`, certificate, `"custom"`, `custom-value\u009b\u007f\u061c\u202e\u2066`, `key\u200e`} {
		if !bytes.Contains(output, []byte(want)) {
			t.Errorf("protected header output missing %q:\n%q", want, output)
		}
	}
	assertEscapedControlRunes(t, output, '\u009b', '\x7f', '\u061c', '\u200e', '\u202e', '\u2066')
}

func TestDecodeAndPrintJWE_WithDecryption(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"user1","name":"Jane Doe"}`))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	if !strings.Contains(plain, "Protected Header") {
		t.Error("output missing Protected Header label")
	}
	if !strings.Contains(plain, "Decrypted Payload") {
		t.Error("output missing Decrypted Payload label")
	}
	if !strings.Contains(plain, "Jane Doe") {
		t.Error("output missing decrypted name value")
	}
	if !strings.Contains(plain, `"sub"`) {
		t.Error("output missing decrypted sub key")
	}
}

// The JWE path resolves its decryption key through the same headerKID, so a
// non-string "kid" must fail closed here too instead of silently taking the
// first entry of a JWK Set. go-jose refuses such a header while parsing, so
// the refusal arrives before headerKID is even reached; this pins the outcome
// so a future parser change cannot let it through unnoticed.
func TestDecodeJWE_RejectsNonStringKID(t *testing.T) {
	key := generateRSAKey(t)
	keyPath := writeKeyFile(t, key)
	token := encryptJWE(t, key, []byte(`{"sub":"user1"}`))

	// Rewrite only the protected header segment; the key is resolved from it
	// before any decryption is attempted.
	_, rest, _ := strings.Cut(token, ".")
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP","enc":"A256GCM","kid":123}`))
	tampered := header + "." + rest

	for _, tc := range []struct {
		name string
		fn   func(w *bytes.Buffer) error
	}{
		{name: "human", fn: func(w *bytes.Buffer) error { return decodeAndPrintJWE(w, tampered, keyPath) }},
		{name: "json", fn: func(w *bytes.Buffer) error { return decodeJWEJSON(w, tampered, keyPath) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := tc.fn(&buf)
			if err == nil {
				t.Fatalf("JWE with a non-string kid accepted:\n%s", buf.String())
			}
			if !errors.Is(err, errNonStringKID) && !strings.Contains(err.Error(), "key ID") {
				t.Errorf("error should reject the kid header, got %v", err)
			}
		})
	}
}

func TestDecodeAndPrintJWE_WithTimestampFormatting(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"user1","iat":1516239022}`))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	if !strings.Contains(plain, "2018-01-18T01:30:22Z") {
		t.Error("output missing formatted timestamp")
	}
	if !strings.Contains(plain, "(1516239022)") {
		t.Error("output missing original epoch value in formatted timestamp")
	}
}

func TestDecodeAndPrintJWE_PreservesLargeJSONNumberInObject(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"value":9007199254740993}`))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())
	if !strings.Contains(plain, "9007199254740993") {
		t.Errorf("output did not preserve large JSON number:\n%s", plain)
	}
}

func TestDecodeAndPrintJWE_InvalidToken(t *testing.T) {
	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, "a.b.c.d.e", "")
	if err == nil {
		t.Fatal("expected error for invalid JWE token")
	}
	if !strings.Contains(err.Error(), "parsing JWE") {
		t.Errorf("expected parsing error, got: %v", err)
	}
}

func TestDecodeAndPrintJWE_WrongKey(t *testing.T) {
	key := generateRSAKey(t)
	wrongKey := generateDistinctRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"user1"}`))
	keyPath := writeKeyFile(t, wrongKey)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err == nil {
		t.Fatal("expected error when decrypting with wrong key")
	}
	if !strings.Contains(err.Error(), "decrypting JWE") {
		t.Errorf("expected decrypting error, got: %v", err)
	}
}

// TestDecodeAndPrintJWE_UnusableKeyPrintsNothing pins that the key is resolved
// before any section is written, so an unusable key yields the error alone
// rather than a partial Protected Header ahead of it.
func TestDecodeAndPrintJWE_UnusableKeyPrintsNothing(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"user1"}`))

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, filepath.Join(t.TempDir(), "missing.pem"))
	if err == nil || !strings.Contains(err.Error(), "loading decryption key") {
		t.Fatalf("expected key loading error, got: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no output before the key error, got:\n%s", buf.String())
	}
}

func TestDecodeAndPrintJWE_NonJSONPayload(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte("plain text content, not JSON"))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	if !strings.Contains(plain, "Decrypted Payload") {
		t.Error("output missing Decrypted Payload label")
	}
	if !strings.Contains(plain, "plain text content") {
		t.Error("output missing plaintext content")
	}
}

func TestDecodeAndPrintJWE_NonJSONPayloadEscapesTerminalControls(t *testing.T) {
	key := generateRSAKey(t)
	plaintext := []byte("before\x1b]0;unsafe title\x07after\rline\x1b[31mred c1:\u009d\u009c invalid:")
	plaintext = append(plaintext, 0xff, 0xc0, 0xaf)
	plaintext = append(plaintext, []byte(" bidi:\u061c\u200e\u200f\u202e\u2066 join:\u200d")...)
	token := encryptJWE(t, key, plaintext)
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.Bytes()
	escaped := `before\x1b]0;unsafe title\x07after\x0dline\x1b[31mred c1:\u009d\u009c invalid:\xff\xc0\xaf bidi:\u061c\u200e\u200f\u202e\u2066 join:` + "\u200d"
	if !bytes.Contains(output, []byte(escaped)) {
		t.Errorf("output missing visibly escaped plaintext %q:\n%q", escaped, output)
	}
	for _, control := range []byte{'\x1b', '\x07', '\r'} {
		if bytes.Contains(output, []byte{control}) {
			t.Errorf("output contains literal terminal control 0x%02x:\n%q", control, output)
		}
	}
	for _, unsafe := range [][]byte{[]byte("\u009d"), []byte("\u009c"), {0xff}, {0xc0, 0xaf}} {
		if bytes.Contains(output, unsafe) {
			t.Errorf("output contains literal unsafe bytes % x:\n%q", unsafe, output)
		}
	}
}

func TestDecodeAndPrintJWE_DottedTextPayload(t *testing.T) {
	key := generateRSAKey(t)
	// Two dots make this look like a nested JWT, but it is not one.
	token := encryptJWE(t, key, []byte("not.a.jwt"))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	if strings.Contains(plain, "nested") {
		t.Errorf("output contains nested label for non-token payload:\n%s", plain)
	}
	if got := strings.Count(plain, "Decrypted Payload"); got != 1 {
		t.Errorf("expected exactly one Decrypted Payload label, got %d:\n%s", got, plain)
	}
	if !strings.Contains(plain, "not.a.jwt") {
		t.Error("output missing raw payload text")
	}
}

func TestDecodeAndPrintJWE_JSONArrayPayload(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`[{"id":1,"name":"first"},{"id":2,"name":"second"}]`))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	if !strings.Contains(plain, "Decrypted Payload") {
		t.Error("output missing Decrypted Payload label")
	}
	if !strings.Contains(plain, "first") {
		t.Error("output missing first array element value")
	}
	if !strings.Contains(plain, "second") {
		t.Error("output missing second array element value")
	}
	// Should be pretty-printed, not raw.
	if !strings.Contains(plain, `"id"`) {
		t.Error("output missing pretty-printed key")
	}
}

func TestDecodeAndPrintJWE_JSONObjectEscapesControls(t *testing.T) {
	key := generateRSAKey(t)
	plaintext := []byte(`{"csi":"\u009b","osc":"\u009d","st":"\u009c","del":"\u007f","bidi":"\u061c\u200e\u202e\u2066","key\u009b":"safe","key\u200f":"safe"}`)
	token := encryptJWE(t, key, plaintext)
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.Bytes()
	assertEscapedControlRunes(t, output, '\u009b', '\u009d', '\u009c', '\x7f', '\u061c', '\u200e', '\u200f', '\u202e', '\u2066')
	for _, visible := range []string{`key\u009b`, `key\u200f`} {
		if !bytes.Contains(output, []byte(visible)) {
			t.Errorf("output missing visibly escaped control in object key %q:\n%q", visible, output)
		}
	}
}

func TestDecodeAndPrintJWE_JSONArrayEscapesControls(t *testing.T) {
	key := generateRSAKey(t)
	plaintext := []byte(`["\u009b","\u009d","\u009c","\u007f","\u061c","\u202e","\u2066",{"key\u009d":"value\u009c","key\u200e":"value\u200f"}]`)
	token := encryptJWE(t, key, plaintext)
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.Bytes()
	assertEscapedControlRunes(t, output, '\u009b', '\u009d', '\u009c', '\x7f', '\u061c', '\u200e', '\u200f', '\u202e', '\u2066')
	for _, visible := range []string{`key\u009d`, `value\u009c`, `key\u200e`, `value\u200f`} {
		if !bytes.Contains(output, []byte(visible)) {
			t.Errorf("output missing %q from array object:\n%q", visible, output)
		}
	}
}

func TestDecodeAndPrintJWE_PreservesLargeJSONNumberInArray(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`[9007199254740993]`))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())
	if !strings.Contains(plain, "9007199254740993") {
		t.Errorf("output did not preserve large JSON number:\n%s", plain)
	}
}

// --- partSize ----------------------------------------------------------------

func TestPartSize_ValidBase64(t *testing.T) {
	data := base64.RawURLEncoding.EncodeToString([]byte("hello world"))
	if got := partSize(data); got != "11 bytes" {
		t.Errorf("expected 11 bytes, got %q", got)
	}
}

func TestPartSize_InvalidBase64(t *testing.T) {
	if got := partSize("!!!invalid!!!"); got != "invalid base64url" {
		t.Errorf("expected invalid base64url, got %q", got)
	}
}

func TestPartSize_Empty(t *testing.T) {
	if got := partSize(""); got != "0 bytes" {
		t.Errorf("expected 0 bytes for empty string, got %q", got)
	}
}

// --- jweProtectedHeaderMap ---------------------------------------------------

func TestJWEProtectedHeaderMap_PreservesAllFields(t *testing.T) {
	headerJSON := []byte(`{"alg":"dir","enc":"A256GCM","x5c":["certificate"],"custom":"custom-value","large":9007199254740993}`)
	token := base64.RawURLEncoding.EncodeToString(headerJSON) + ".a.b.c.d"

	header, err := jweProtectedHeaderMap(token)
	if err != nil {
		t.Fatalf("decoding protected header: %v", err)
	}
	if got := header["alg"]; got != "dir" {
		t.Errorf("alg = %v (%T), want dir", got, got)
	}
	if got := header["enc"]; got != "A256GCM" {
		t.Errorf("enc = %v (%T), want A256GCM", got, got)
	}
	x5c, ok := header["x5c"].([]any)
	if !ok || len(x5c) != 1 || x5c[0] != "certificate" {
		t.Errorf("x5c = %v (%T), want [certificate]", header["x5c"], header["x5c"])
	}
	if got := header["custom"]; got != "custom-value" {
		t.Errorf("custom = %v (%T), want custom-value", got, got)
	}
	large, ok := header["large"].(json.Number)
	if !ok {
		t.Fatalf("large = %v (%T), want json.Number", header["large"], header["large"])
	}
	if got := large.String(); got != "9007199254740993" {
		t.Errorf("large = %q, want 9007199254740993", got)
	}
}

func TestJWEProtectedHeaderMap_RejectsMalformedHeaders(t *testing.T) {
	encoded := func(data string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(data)) + ".a.b.c.d"
	}
	tests := []struct {
		name      string
		token     string
		wantError string
	}{
		{name: "missing dot", token: "protected", wantError: "no protected header segment"},
		{name: "invalid base64url", token: "%%%.a.b.c.d", wantError: "decoding JWE protected header"},
		{name: "non-object JSON", token: encoded(`["not","an","object"]`), wantError: "parsing JWE protected header"},
		{name: "null JSON", token: encoded(`null`), wantError: "parsing JWE protected header"},
		{name: "trailing JSON data", token: encoded(`{"alg":"dir"} {"enc":"A256GCM"}`), wantError: "parsing JWE protected header"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jweProtectedHeaderMap(tt.token)
			if err == nil {
				t.Fatal("expected protected header error")
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("error = %q, want context %q", err, tt.wantError)
			}
		})
	}
}

// --- printEncryptedParts -----------------------------------------------------

func TestPrintEncryptedParts_ShowsAllParts(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"test"}`))

	var buf bytes.Buffer
	printEncryptedParts(&buf, token)

	plain := stripANSI(buf.String())

	checks := []string{"Encrypted Key", "IV", "Ciphertext", "Auth Tag", "bytes"}
	for _, check := range checks {
		if !strings.Contains(plain, check) {
			t.Errorf("output missing %q", check)
		}
	}
}

func TestPrintEncryptedParts_InvalidBase64Part(t *testing.T) {
	var buf bytes.Buffer
	token := "aGVhZGVy.!!!not-base64!!!.aXY.Y2lwaGVy.dGFn"
	err := printEncryptedParts(&buf, token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())
	if !strings.Contains(plain, "Encrypted Key : invalid base64url") {
		t.Errorf("expected invalid base64url marker, got:\n%s", plain)
	}
}

func TestPrintEncryptedParts_WrongPartCount(t *testing.T) {
	// Should not panic or produce output for non-5-part input.
	var buf bytes.Buffer
	printEncryptedParts(&buf, "a.b.c")
	if buf.String() != "" {
		t.Errorf("expected no output for 3-part input, got: %q", buf.String())
	}
}

// --- End-to-end JWE via decodeAndPrintJWE ------------------------------------

func TestDecodeAndPrintJWE_EndToEnd_HeaderOnly(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"e2e-test","role":"admin"}`))

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	// Should show header but NOT decrypted content.
	if !strings.Contains(plain, "Protected Header") {
		t.Error("output missing Protected Header")
	}
	if strings.Contains(plain, "e2e-test") {
		t.Error("output should NOT contain encrypted payload content without key")
	}
	if strings.Contains(plain, "admin") {
		t.Error("output should NOT contain encrypted payload content without key")
	}
}

func TestDecodeAndPrintJWE_EndToEnd_WithDecrypt(t *testing.T) {
	key := generateRSAKey(t)
	token := encryptJWE(t, key, []byte(`{"sub":"e2e-test","role":"admin","iat":1700000000}`))
	keyPath := writeKeyFile(t, key)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(buf.String())

	checks := []string{
		"Protected Header",
		"RSA-OAEP-256",
		"A256GCM",
		"Decrypted Payload",
		`"sub"`,
		"e2e-test",
		`"role"`,
		"admin",
	}
	for _, check := range checks {
		if !strings.Contains(plain, check) {
			t.Errorf("output missing %q", check)
		}
	}

	// Timestamp should be formatted with original epoch value.
	if !strings.Contains(plain, "(1700000000)") {
		t.Error("output missing original epoch value in formatted timestamp")
	}
}

// --- Algorithm coverage: key management algorithms ---------------------------
//
// Each family runs the same two checks per algorithm — decode without a key
// (header and encrypted-part metadata) and decode with one (decrypted payload)
// — so they share assertJWEHeaderOnly/assertJWEDecrypts and differ only in how
// the key for that family is made.

func TestDecodeAndPrintJWE_RSAKeyAlgorithms(t *testing.T) {
	tests := []struct {
		name   string
		keyAlg jose.KeyAlgorithm
	}{
		{"RSA-OAEP", jose.RSA_OAEP},
		{"RSA-OAEP-256", jose.RSA_OAEP_256},
		{"RSA1_5", jose.RSA1_5},
	}

	for _, tt := range tests {
		key := generateRSAKey(t)

		t.Run(tt.name+"/header_only", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, jose.A128GCM, &key.PublicKey, []byte(`{"sub":"rsa-test"}`))
			assertJWEHeaderOnly(t, token, tt.name, "A128GCM")
		})

		t.Run(tt.name+"/decrypt", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, jose.A128GCM, &key.PublicKey, []byte(`{"sub":"rsa-test","role":"user"}`))
			assertJWEDecrypts(t, token, writeKeyFile(t, key), "rsa-test", "user")
		})
	}
}

func TestDecodeAndPrintJWE_ECDHESKeyAlgorithms(t *testing.T) {
	tests := []struct {
		name   string
		keyAlg jose.KeyAlgorithm
	}{
		{"ECDH-ES", jose.ECDH_ES},
		{"ECDH-ES+A128KW", jose.ECDH_ES_A128KW},
		{"ECDH-ES+A192KW", jose.ECDH_ES_A192KW},
		{"ECDH-ES+A256KW", jose.ECDH_ES_A256KW},
	}

	for _, tt := range tests {
		key := generateECKey(t)

		t.Run(tt.name+"/header_only", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, jose.A128GCM, &key.PublicKey, []byte(`{"sub":"ec-test"}`))
			assertJWEHeaderOnly(t, token, tt.name)
		})

		t.Run(tt.name+"/decrypt", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, jose.A128GCM, &key.PublicKey, []byte(`{"sub":"ec-test","data":"secret"}`))
			assertJWEDecrypts(t, token, writeECKeyFile(t, key), "ec-test", "secret")
		})
	}
}

func TestDecodeAndPrintJWE_AESKeyWrappingAlgorithms(t *testing.T) {
	tests := []struct {
		name    string
		keyAlg  jose.KeyAlgorithm
		enc     jose.ContentEncryption
		keySize int
	}{
		{"A128KW", jose.A128KW, jose.A128GCM, 16},
		{"A192KW", jose.A192KW, jose.A128GCM, 24},
		{"A256KW", jose.A256KW, jose.A128GCM, 32},
		{"A128GCMKW", jose.A128GCMKW, jose.A256GCM, 16},
		{"A192GCMKW", jose.A192GCMKW, jose.A256GCM, 24},
		{"A256GCMKW", jose.A256GCMKW, jose.A256GCM, 32},
	}

	for _, tt := range tests {
		symKey := randomSymmetricKey(t, tt.keySize)

		t.Run(tt.name+"/header_only", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, tt.enc, symKey, []byte(`{"sub":"aeskw-test"}`))
			assertJWEHeaderOnly(t, token, tt.name)
		})

		t.Run(tt.name+"/decrypt", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, tt.enc, symKey, []byte(`{"sub":"aeskw-test","msg":"hello"}`))
			assertJWEDecrypts(t, token, symmetricKeyArg(t, symKey), "aeskw-test", "hello")
		})
	}
}

func TestDecodeAndPrintJWE_DirectKeyAgreement(t *testing.T) {
	contentEncs := []struct {
		name string
		enc  jose.ContentEncryption
	}{
		{"A128CBC-HS256", jose.A128CBC_HS256},
		{"A256CBC-HS512", jose.A256CBC_HS512},
		{"A128GCM", jose.A128GCM},
		{"A256GCM", jose.A256GCM},
	}

	for _, tt := range contentEncs {
		symKey := symmetricKeyForEnc(t, tt.enc)

		t.Run(tt.name+"/header_only", func(t *testing.T) {
			token := encryptJWEGeneric(t, jose.DIRECT, tt.enc, symKey, []byte(`{"sub":"dir-test"}`))
			assertJWEHeaderOnly(t, token, "dir", tt.name)
		})

		t.Run(tt.name+"/decrypt", func(t *testing.T) {
			token := encryptJWEGeneric(t, jose.DIRECT, tt.enc, symKey, []byte(`{"sub":"dir-test","val":"direct"}`))
			assertJWEDecrypts(t, token, symmetricKeyArg(t, symKey), "dir-test", "direct")
		})
	}
}

func TestDecodeAndPrintJWE_PBES2KeyAlgorithms(t *testing.T) {
	tests := []struct {
		name   string
		keyAlg jose.KeyAlgorithm
	}{
		{"PBES2-HS256+A128KW", jose.PBES2_HS256_A128KW},
		{"PBES2-HS384+A192KW", jose.PBES2_HS384_A192KW},
		{"PBES2-HS512+A256KW", jose.PBES2_HS512_A256KW},
	}

	password := []byte("test-password-for-jwtd")

	for _, tt := range tests {
		t.Run(tt.name+"/header_only", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, jose.A128GCM, password, []byte(`{"sub":"pbes2-test"}`))
			assertJWEHeaderOnly(t, token, tt.name)
		})

		t.Run(tt.name+"/decrypt", func(t *testing.T) {
			token := encryptJWEGeneric(t, tt.keyAlg, jose.A128GCM, password, []byte(`{"sub":"pbes2-test","auth":"pass"}`))
			// For PBES2 the "key" is a password, so it is passed as an
			// explicit literal secret.
			assertJWEDecrypts(t, token, "raw:"+string(password), "pbes2-test", "pass")
		})
	}
}

// --- Algorithm coverage: content encryption algorithms -----------------------

func TestDecodeAndPrintJWE_ContentEncryptionAlgorithms(t *testing.T) {
	tests := []struct {
		name string
		enc  jose.ContentEncryption
	}{
		{"A128CBC-HS256", jose.A128CBC_HS256},
		{"A192CBC-HS384", jose.A192CBC_HS384},
		{"A256CBC-HS512", jose.A256CBC_HS512},
		{"A128GCM", jose.A128GCM},
		{"A192GCM", jose.A192GCM},
		{"A256GCM", jose.A256GCM},
	}

	key := generateRSAKey(t)

	for _, tt := range tests {
		t.Run(tt.name+"/header_only", func(t *testing.T) {
			token := encryptJWEGeneric(t, jose.RSA_OAEP, tt.enc, &key.PublicKey, []byte(`{"sub":"enc-test"}`))
			assertJWEHeaderOnly(t, token, tt.name, "RSA-OAEP")
		})

		t.Run(tt.name+"/decrypt", func(t *testing.T) {
			token := encryptJWEGeneric(t, jose.RSA_OAEP, tt.enc, &key.PublicKey, []byte(`{"sub":"enc-test","enc_alg":"tested"}`))
			assertJWEDecrypts(t, token, writeKeyFile(t, key), "enc-test", "tested")
		})
	}
}

// --- Cross-algorithm combinations --------------------------------------------

func TestDecodeAndPrintJWE_ECDHES_WithAllContentEncryptions(t *testing.T) {
	contentEncs := []jose.ContentEncryption{
		jose.A128CBC_HS256,
		jose.A256CBC_HS512,
		jose.A128GCM,
		jose.A256GCM,
	}

	key := generateECKey(t)
	keyPath := writeECKeyFile(t, key)

	for _, enc := range contentEncs {
		t.Run("ECDH-ES+A256KW/"+string(enc), func(t *testing.T) {
			token := encryptJWEGeneric(t, jose.ECDH_ES_A256KW, enc, &key.PublicKey,
				[]byte(`{"sub":"cross-test","msg":"combo"}`))
			assertJWEDecrypts(t, token, keyPath, "cross-test", "combo")
		})
	}
}

func TestDecodeAndPrintJWE_A256KW_WithAllContentEncryptions(t *testing.T) {
	contentEncs := []jose.ContentEncryption{
		jose.A128CBC_HS256,
		jose.A192CBC_HS384,
		jose.A256CBC_HS512,
		jose.A128GCM,
		jose.A192GCM,
		jose.A256GCM,
	}

	symKey := randomSymmetricKey(t, 32)
	keyArg := symmetricKeyArg(t, symKey)

	for _, enc := range contentEncs {
		t.Run("A256KW/"+string(enc), func(t *testing.T) {
			token := encryptJWEGeneric(t, jose.A256KW, enc, symKey,
				[]byte(`{"sub":"a256kw-combo","result":"success"}`))
			assertJWEDecrypts(t, token, keyArg, "a256kw-combo", "success")
		})
	}
}

// --- nested JWE-in-JWE -------------------------------------------------------

func TestDecodeAndPrintJWE_NestedJWE(t *testing.T) {
	// Create inner JWE encrypted with innerKey.
	innerKey := make([]byte, 32)
	if _, err := rand.Read(innerKey); err != nil {
		t.Fatalf("generating inner key: %v", err)
	}
	innerJWE := encryptJWEGeneric(t, jose.A256KW, jose.A128CBC_HS256, innerKey, []byte(`{"secret":"nested"}`))

	// Create outer JWE that wraps the inner JWE.
	outerKey := generateRSAKey(t)
	outerJWE := encryptJWE(t, outerKey, []byte(innerJWE))

	outerKeyPath := writeKeyFile(t, outerKey)

	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, outerJWE, outerKeyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := stripANSI(buf.String())
	// Should detect the nested JWE and display its header.
	if !strings.Contains(output, "nested JWE") {
		t.Errorf("expected nested JWE detection, got:\n%s", output)
	}
	// Should show the inner JWE's protected header (A256KW algorithm).
	if !strings.Contains(output, "A256KW") {
		t.Errorf("expected inner JWE algorithm in output, got:\n%s", output)
	}
}

// --- nested JWT inside JWE ---------------------------------------------------

func TestDecodeAndPrintJWE_NestedJWT(t *testing.T) {
	// Create a signed JWT.
	signingKey := generateRSAKey(t)
	claims := jwt.MapClaims{
		"sub": "nested-jwt-test",
		"iss": "jwtd",
		"iat": float64(time.Now().Unix()),
	}
	innerJWT := signJWT(t, signingKey, claims)

	// Encrypt the JWT inside a JWE.
	encKey := generateDistinctRSAKey(t)
	jweToken := encryptJWE(t, encKey, []byte(innerJWT))

	encKeyPath := writeKeyFile(t, encKey)

	var buf bytes.Buffer
	// The outer key is an RSA key the inner JWT was not signed with, so the
	// nested signature verdict is INVALID and its sentinel reaches the caller.
	err := decodeAndPrintJWE(&buf, jweToken, encKeyPath)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature from the nested token, got: %v", err)
	}

	output := stripANSI(buf.String())

	// Should detect the nested JWT.
	if !strings.Contains(output, "nested JWT") {
		t.Errorf("expected 'nested JWT' label, got:\n%s", output)
	}

	// Should display the inner JWT header.
	if !strings.Contains(output, "RS256") {
		t.Errorf("expected inner JWT algorithm RS256, got:\n%s", output)
	}

	// Should display the inner JWT payload.
	if !strings.Contains(output, "nested-jwt-test") {
		t.Errorf("expected inner JWT subject claim, got:\n%s", output)
	}

	// Should display the inner JWT signature.
	if !strings.Contains(output, "Signature") {
		t.Errorf("expected inner JWT signature section, got:\n%s", output)
	}
}

func TestDecodeAndPrintJWE_NestedJWTEscapesC1Controls(t *testing.T) {
	innerJWT := makeJWT(
		`{"alg":"none"}`,
		`{"claim":"before\u009bafter","osc":"\u009d","st":"\u009c"}`,
		"",
	)
	encKey := generateRSAKey(t)
	jweToken := encryptJWE(t, encKey, []byte(innerJWT))
	encKeyPath := writeKeyFile(t, encKey)

	var buf bytes.Buffer
	// alg "none" is outside the outer RSA key's allowlist, so the nested
	// verdict is INVALID; the sections are still rendered.
	if err := decodeAndPrintJWE(&buf, jweToken, encKeyPath); !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature from the nested token, got: %v", err)
	}

	output := buf.Bytes()
	if !bytes.Contains(output, []byte("nested JWT")) {
		t.Fatalf("expected nested JWT output, got:\n%q", output)
	}
	assertEscapedControlRunes(t, output, '\u009b', '\u009d', '\u009c')
}

// --- the key applies to nested tokens too ------------------------------------

// A JWE whose plaintext is another JWE to the same key must be decrypted all the
// way down: before the key was threaded into printDecryptedPayload, the inner
// token fell back to encrypted part sizes and the "use a key" hint.
func TestDecodeAndPrintJWE_NestedJWEDecryptsWithOuterKey(t *testing.T) {
	key := generateRSAKey(t)
	keyPath := writeKeyFile(t, key)

	innerJWE := encryptJWE(t, key, []byte(`{"secret":"inner-plaintext"}`))
	outerJWE := encryptJWE(t, key, []byte(innerJWE))

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, outerJWE, keyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := stripANSI(buf.String())
	assertOutputContains(t, output, "nested JWE", "inner-plaintext")
	if strings.Contains(output, "provide a decryption key") {
		t.Errorf("inner JWE was not decrypted with the outer key, got:\n%s", output)
	}
	if strings.Contains(output, "Encrypted Content") {
		t.Errorf("inner JWE reported encrypted part sizes despite a usable key, got:\n%s", output)
	}
}

// A JWE whose plaintext is a JWS signed with the same secret must get a real
// Signature verdict, so the exit code can reflect the innermost check.
func TestDecodeAndPrintJWE_NestedJWTVerifiesWithOuterKey(t *testing.T) {
	tests := []struct {
		name        string
		signWith    func(secret []byte) []byte
		wantVerdict string
		wantErr     error
	}{
		{"valid signature", func(secret []byte) []byte { return secret }, "Signature: VALID", nil},
		{"wrong secret", func(secret []byte) []byte { return []byte("a-different-secret-entirely") }, "Signature: INVALID", errInvalidSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := randomSymmetricKey(t, 32)
			keyArg := symmetricKeyArg(t, secret)

			innerJWT := signJWTWithHMAC(t, tt.signWith(secret), jwt.MapClaims{"sub": "nested-verified"})
			outerJWE := encryptJWEGeneric(t, jose.A256KW, jose.A256GCM, secret, []byte(innerJWT))

			var buf bytes.Buffer
			err := decodeAndPrintJWE(&buf, outerJWE, keyArg)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}

			output := stripANSI(buf.String())
			assertOutputContains(t, output, "nested JWT", "nested-verified", tt.wantVerdict)
		})
	}
}

// A nested token the outer key simply cannot be used for must not lose its
// sections: the decode is retried keyless, which is what it produced before.
func TestDecodeAndPrintJWE_NestedJWEFallsBackWhenKeyDoesNotFit(t *testing.T) {
	outerKey := generateRSAKey(t)
	outerKeyPath := writeKeyFile(t, outerKey)

	innerKey := randomSymmetricKey(t, 32)
	innerJWE := encryptJWEGeneric(t, jose.A256KW, jose.A128CBC_HS256, innerKey, []byte(`{"secret":"nested"}`))
	outerJWE := encryptJWE(t, outerKey, []byte(innerJWE))

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, outerJWE, outerKeyPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := stripANSI(buf.String())
	assertOutputContains(t, output, "nested JWE", "A256KW", "provide a decryption key")
}

func TestDecodeAndPrintJWE_JWKSetDisambiguatesByUseAndAlg(t *testing.T) {
	sigKey := generateRSAKey(t)
	encKey := generateDistinctRSAKey(t)
	jwksPath := writeJWKSetFile(t, "jwks.json",
		jose.JSONWebKey{Key: sigKey, KeyID: "shared-kid", Use: "sig", Algorithm: "RS256"},
		jose.JSONWebKey{Key: encKey, KeyID: "shared-kid", Use: "enc", Algorithm: "RSA-OAEP-256"},
	)

	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &encKey.PublicKey, KeyID: "shared-kid"},
		nil,
	)
	if err != nil {
		t.Fatalf("creating encrypter: %v", err)
	}
	jwe, err := enc.Encrypt([]byte(`{"sub":"jwe-disambiguated"}`))
	if err != nil {
		t.Fatalf("encrypting: %v", err)
	}
	token, err := jwe.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWE: %v", err)
	}

	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, jwksPath); err != nil {
		t.Fatalf("human decode failed: %v", err)
	}
	assertOutputContains(t, buf.String(), "Decrypted Payload", "jwe-disambiguated")

	var jsonBuf bytes.Buffer
	if err := decodeJWEJSON(&jsonBuf, token, jwksPath); err != nil {
		t.Fatalf("json decode failed: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), "jwe-disambiguated") {
		t.Errorf("json output missing decrypted payload:\n%s", jsonBuf.String())
	}
}

// go-jose validates x5c itself while parsing a JWE, so unlike a JWS, a JWE
// whose protected header carries a malformed x5c does not decode. This pins
// that behaviour so the documentation stays accurate.
func TestDecodeJWE_MalformedX5CIsAParseError(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP","enc":"A256GCM","x5c":["AAAA"]}`))
	token := header + ".AAAA.AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA"
	var buf bytes.Buffer
	err := decodeAndPrintJWE(&buf, token, "")
	if err == nil || !strings.Contains(err.Error(), "x5c") {
		t.Fatalf("err = %v, want go-jose's x5c parse error", err)
	}
}
