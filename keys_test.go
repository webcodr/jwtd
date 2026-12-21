package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

// --- loadKey -----------------------------------------------------------------

func TestLoadKey_FromPEMFile(t *testing.T) {
	key := generateRSAKey(t)
	keyPath := writeKeyFile(t, key)

	loaded, err := loadKey(keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaKey, ok := loaded.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", loaded)
	}
	if rsaKey.N.Cmp(key.N) != 0 {
		t.Error("loaded key does not match original")
	}
}

// Opaque bytes passed inline used to become a symmetric key by inference.
// That inference is what made unsupported public key formats forgeable, so it
// is gone: the caller must say what the bytes are.
func TestLoadKey_RejectsInlineOpaqueBase64(t *testing.T) {
	rawKey := make([]byte, 32)
	for i := range rawKey {
		rawKey[i] = byte(i)
	}
	b64 := base64.StdEncoding.EncodeToString(rawKey)

	loaded, err := loadKey(b64)
	if err == nil {
		t.Fatalf("inline opaque base64 accepted as a %T key; symmetric secrets must be explicit", loaded)
	}
	if !strings.Contains(err.Error(), "raw:<secret> or hmac:<file>") {
		t.Errorf("error must name the explicit forms so the fix is obvious, got: %v", err)
	}
}

func TestLoadKey_SymmetricKeyFromExplicitFile(t *testing.T) {
	symKey := make([]byte, 32)
	if _, err := rand.Read(symKey); err != nil {
		t.Fatalf("generating key: %v", err)
	}

	loaded, err := loadKey(symmetricKeyArg(t, symKey))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := loaded.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", loaded)
	}
	if !bytes.Equal(got, symKey) {
		t.Errorf("hmac: key modified: expected % x, got % x", symKey, got)
	}
}

func TestLoadKey_InvalidInput(t *testing.T) {
	_, err := loadKey("not-a-file-and-not-base64!!!")
	if err == nil {
		t.Fatal("expected error for invalid key input")
	}
}

func TestLoadKey_RawPrefix(t *testing.T) {
	loaded, err := loadKey("raw:my-literal-secret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	symKey, ok := loaded.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", loaded)
	}
	if string(symKey) != "my-literal-secret" {
		t.Errorf("expected literal secret, got %q", symKey)
	}
}

func TestLoadKey_TextKeyFileTrimsTrailingNewline(t *testing.T) {
	path := writeTempFile(t, "secret.txt", []byte("my-text-secret\n"))

	loaded, err := loadKey("hmac:" + path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	symKey, ok := loaded.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", loaded)
	}
	if string(symKey) != "my-text-secret" {
		t.Errorf("expected trailing newline trimmed, got %q", symKey)
	}
}

func TestLoadKey_BinaryKeyFileKeepsTrailingNewlineByte(t *testing.T) {
	binKey := []byte{0x00, 0x01, 0xfe, 0xff, '\n'}
	keyPath := writeSymmetricKeyFile(t, binKey)

	loaded, err := loadKey("hmac:" + keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	symKey, ok := loaded.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", loaded)
	}
	if !bytes.Equal(symKey, binKey) {
		t.Errorf("binary key modified: expected % x, got % x", binKey, symKey)
	}
}

// --- loadKey with EC keys ----------------------------------------------------

func TestLoadKey_FromECPEMFile(t *testing.T) {
	key := generateECKey(t)
	keyPath := writeECKeyFile(t, key)

	loaded, err := loadKey(keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ecKey, ok := loaded.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", loaded)
	}
	if ecKey.X.Cmp(key.X) != 0 || ecKey.Y.Cmp(key.Y) != 0 {
		t.Error("loaded EC key does not match original")
	}
}

func TestLoadKey_FromBase64EncodedPEM(t *testing.T) {
	key := generateRSAKey(t)
	der := x509.MarshalPKCS1PrivateKey(key)
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}
	pemBytes := pem.EncodeToMemory(block)
	b64 := base64.StdEncoding.EncodeToString(pemBytes)

	loaded, err := loadKey(b64)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaKey, ok := loaded.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", loaded)
	}
	if rsaKey.N.Cmp(key.N) != 0 {
		t.Error("loaded key does not match original")
	}
}

func TestLoadKey_RSAPublicKeyFromPEMFile(t *testing.T) {
	priv := generateRSAKey(t)
	keyPath := writeRSAPublicKeyFile(t, &priv.PublicKey)

	loaded, err := loadKey(keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv.PublicKey.N) != 0 {
		t.Error("loaded RSA public key does not match original")
	}
}

func TestLoadKey_ECPublicKeyFromPEMFile(t *testing.T) {
	priv := generateECKey(t)
	keyPath := writeECPublicKeyFile(t, &priv.PublicKey)

	loaded, err := loadKey(keyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ecPub, ok := loaded.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", loaded)
	}
	if ecPub.X.Cmp(priv.PublicKey.X) != 0 || ecPub.Y.Cmp(priv.PublicKey.Y) != 0 {
		t.Error("loaded EC public key does not match original")
	}
}

func TestLoadKey_RSAPublicKeyFromBase64(t *testing.T) {
	priv := generateRSAKey(t)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	pemBytes := pem.EncodeToMemory(block)
	b64 := base64.StdEncoding.EncodeToString(pemBytes)

	loaded, err := loadKey(b64)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv.PublicKey.N) != 0 {
		t.Error("loaded RSA public key does not match original")
	}
}

func TestLoadKey_PKCS1RSAPublicKeyFromPEMFile(t *testing.T) {
	priv := generateRSAKey(t)
	der := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	block := &pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}
	path := writeTempFile(t, "test-rsa-pub-pkcs1.pem", pem.EncodeToMemory(block))

	loaded, err := loadKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv.PublicKey.N) != 0 {
		t.Error("loaded PKCS1 RSA public key does not match original")
	}
}

func TestLoadKey_X509Certificate(t *testing.T) {
	priv := generateRSAKey(t)
	pemPath, derPath, pemBytes := writeRSACertificateFiles(t, priv)
	tests := []struct {
		name  string
		input string
	}{
		{name: "PEM file", input: pemPath},
		{name: "DER file", input: derPath},
		{name: "base64 PEM", input: base64.StdEncoding.EncodeToString(pemBytes)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loaded, err := loadKey(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			publicKey, ok := loaded.(*rsa.PublicKey)
			if !ok {
				t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
			}
			if publicKey.N.Cmp(priv.PublicKey.N) != 0 || publicKey.E != priv.PublicKey.E {
				t.Error("loaded certificate public key does not match original")
			}
		})
	}
}

func TestLoadKey_RejectsMalformedStructuredData(t *testing.T) {
	unsupportedDER, err := asn1.Marshal(struct{ Value int }{Value: 1})
	if err != nil {
		t.Fatalf("marshaling unsupported DER: %v", err)
	}
	tests := []struct {
		name string
		data []byte
	}{
		{name: "malformed PEM", data: []byte("-----BEGIN PUBLIC KEY-----\nnot-base64\n-----END PUBLIC KEY-----\n")},
		{name: "malformed PEM after preamble", data: []byte("Bag Attributes\n    localKeyID: 01 00\n-----BEGIN PUBLIC KEY-----\nnot-base64\n-----END PUBLIC KEY-----\n")},
		{name: "indented malformed PEM after preamble", data: []byte("Bag Attributes\n    -----BEGIN PUBLIC KEY-----\nnot-base64\n-----END PUBLIC KEY-----\n")},
		{name: "malformed PEM after BOM and preamble", data: []byte("\xef\xbb\xbfBag Attributes\n-----BEGIN PUBLIC KEY-----\nnot-base64\n-----END PUBLIC KEY-----\n")},
		{name: "malformed JWK JSON", data: []byte(`{"kty":"RSA","n":`)},
		{name: "malformed JWK with escaped kty", data: []byte(`{"\u006bty":"oct","k":`)},
		{name: "malformed JWK Set with escaped keys", data: []byte(`{"\u006b\u0065\u0079\u0073":[`)},
		{name: "escaped strings before escaped kty", data: []byte(`{"note":"escaped quote: \" and slash: \\","\u006bty":"oct","k":`)},
		{name: "literal kty after malformed value", data: []byte(`{"bad":truX,"kty":"RSA","n":"public"}`)},
		{name: "escaped kty after malformed value", data: []byte(`{"bad":truX,"\u006bty":"RSA","n":"public"}`)},
		{name: "literal kty after missing comma", data: []byte(`{"note":"x" "kty":"RSA","n":"public"}`)},
		{name: "escaped kty after missing comma", data: []byte(`{"note":"x" "\u006bty":"RSA","n":"public"}`)},
		{name: "literal keys after malformed value", data: []byte(`{"bad":truX,"keys":[`)},
		{name: "escaped keys after malformed value", data: []byte(`{"bad":truX,"\u006b\u0065\u0079\u0073":[`)},
		{name: "literal kty truncated before colon", data: []byte(`{"bad":truX,"kty"`)},
		{name: "escaped kty truncated before colon", data: []byte(`{"bad":truX,"\u006bty"`)},
		{name: "literal kty at EOF after missing comma", data: []byte(`{"note":"x" "kty"`)},
		{name: "escaped kty at EOF after malformed value", data: []byte(`{"bad":truX "\u006bty"`)},
		{name: "literal keys at EOF after missing comma", data: []byte(`{"note":"x" "keys"`)},
		{name: "escaped keys at EOF after malformed value", data: []byte(`{"bad":truX "\u006b\u0065\u0079\u0073"`)},
		{name: "literal kty with missing colon", data: []byte(`{"kty" "RSA","n":"public"}`)},
		{name: "escaped kty with missing colon", data: []byte(`{"\u006bty" "RSA","n":"public"}`)},
		{name: "literal keys with missing colon", data: []byte(`{"keys" [{"kty":"RSA"}]}`)},
		{name: "escaped keys with missing colon", data: []byte(`{"\u006b\u0065\u0079\u0073" [{"kty":"RSA"}]}`)},
		{name: "literal kty with replaced colon", data: []byte(`{"kty";"RSA","n":"public"}`)},
		{name: "escaped kty with replaced colon", data: []byte(`{"\u006bty";"RSA","n":"public"}`)},
		{name: "literal keys with replaced colon", data: []byte(`{"keys"=[{"kty":"RSA"}]}`)},
		{name: "escaped keys with replaced colon", data: []byte(`{"\u006b\u0065\u0079\u0073"=[{"kty":"RSA"}]}`)},
		{name: "truncated first member name", data: []byte(`{"kty`)},
		{name: "BOM-prefixed escaped truncated first member name", data: []byte("\xef\xbb\xbf \n{\t\"\\u006b")},
		{name: "malformed JWK fields without kty", data: []byte(`{"n":"public","e":"AQAB",`)},
		{name: "marker-like value followed by colon", data: []byte(`{"label":"kty":`)},
		{name: "escaped marker-like value followed by colon", data: []byte(`{"label":"\u006bty":`)},
		{name: "marker-like value followed by missing separator", data: []byte(`{"label":"keys" "opaque"`)},
		{name: "escaped marker-like value followed by replaced separator", data: []byte(`{"label":"\u006bty";opaque`)},
		{name: "escaped quote and backslash value", data: []byte(`{"label":"escaped quote: \" and slash: \\":`)},
		{name: "marker-like object value at EOF", data: []byte(`{"label":"kty"`)},
		{name: "marker-like nested array value", data: []byte(`{"values":["keys":`)},
		{name: "nested metadata kty member", data: []byte(`{"meta":{"kty":"custom"},"bad":truX}`)},
		{name: "marker in truncated value string", data: []byte(`{"label":"truncated kty`)},
		{name: "BOM-prefixed malformed JWK JSON", data: []byte("\xef\xbb\xbf{\"kty\":\"RSA\",\"n\":")},
		{name: "BOM-prefixed malformed JWK with escaped kty", data: []byte("\xef\xbb\xbf{\"\\u006bty\":\"oct\",\"k\":")},
		{name: "valid unsupported JSON object", data: []byte(`{"secret":"value"}`)},
		{name: "unsupported ASN.1 DER sequence", data: unsupportedDER},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Run("file", func(t *testing.T) {
				path := writeTempFile(t, "structured-key", tt.data)
				if loaded, err := loadKey(path); err == nil {
					t.Fatalf("expected parsing error, got %T", loaded)
				} else if !strings.Contains(err.Error(), path) {
					t.Fatalf("expected error to contain key path %q, got %v", path, err)
				}
			})

			t.Run("base64", func(t *testing.T) {
				encoded := base64.StdEncoding.EncodeToString(tt.data)
				if loaded, err := loadKey(encoded); err == nil {
					t.Fatalf("expected parsing error, got %T", loaded)
				}
			})
		})
	}
}

// These inputs used to sit on the structured-vs-opaque heuristic boundary,
// where a misjudgement turned key material into an HMAC secret. The heuristic
// is gone: none of them may become a key unless the caller asks for a
// symmetric secret, and hmac: must then return them byte-exact.
func TestLoadKey_OpaqueDataRequiresExplicitSymmetricForm(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "leading object brace", data: []byte("{opaque-symmetric-key")},
		{name: "lone object brace", data: []byte("{")},
		{name: "object brace followed by whitespace", data: []byte("{ \t")},
		{name: "BOM-prefixed object brace followed by opaque bytes", data: []byte("\xef\xbb\xbf \n{opaque-symmetric-key")},
		{name: "leading array bracket", data: []byte("[opaque-symmetric-key")},
		{name: "valid JSON array", data: []byte(`["opaque","symmetric","key"]`)},
		{name: "ASN.1 sequence with incomplete contents", data: []byte{0x30, 0x03, 0x02, 0x02, 0x01}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, mode := range []string{"file", "base64"} {
				t.Run(mode, func(t *testing.T) {
					input := base64.StdEncoding.EncodeToString(tt.data)
					if mode == "file" {
						input = writeTempFile(t, "opaque-key", tt.data)
					}

					if loaded, err := loadKey(input); err == nil {
						t.Fatalf("opaque %s data accepted as a %T key without an explicit symmetric form", mode, loaded)
					}
				})
			}
		})
	}
}

// --- JWK key loading ---------------------------------------------------------

func TestLoadKey_RSAPrivateKeyFromJWKFile(t *testing.T) {
	priv := generateRSAKey(t)
	path := writeJWKFile(t, "rsa-priv.jwk", priv, "test-rsa")

	loaded, err := loadKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaKey, ok := loaded.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", loaded)
	}
	if rsaKey.N.Cmp(priv.N) != 0 {
		t.Error("loaded RSA private key does not match original")
	}
}

func TestLoadKey_RSAPublicKeyFromJWKFile(t *testing.T) {
	priv := generateRSAKey(t)
	path := writeJWKFile(t, "rsa-pub.jwk", &priv.PublicKey, "test-rsa-pub")

	loaded, err := loadKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv.PublicKey.N) != 0 {
		t.Error("loaded RSA public key does not match original")
	}
}

func TestLoadKey_ECPrivateKeyFromJWKFile(t *testing.T) {
	priv := generateECKey(t)
	path := writeJWKFile(t, "ec-priv.jwk", priv, "test-ec")

	loaded, err := loadKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ecKey, ok := loaded.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", loaded)
	}
	if ecKey.X.Cmp(priv.X) != 0 || ecKey.Y.Cmp(priv.Y) != 0 {
		t.Error("loaded EC key does not match original")
	}
}

func TestLoadKey_JWKSetFirstKey(t *testing.T) {
	priv1 := generateRSAKey(t)
	priv2 := generateDistinctRSAKey(t)
	path := writeJWKSetFile(t, "jwks.json",
		jose.JSONWebKey{Key: &priv1.PublicKey, KeyID: "key-1"},
		jose.JSONWebKey{Key: &priv2.PublicKey, KeyID: "key-2"},
	)

	loaded, err := loadKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	// Should return the first key from the set.
	if rsaPub.N.Cmp(priv1.PublicKey.N) != 0 {
		t.Error("loaded key does not match first key in JWK Set")
	}
}

// writeJWKSet marshals a two-key RSA JWK Set to a temp file and returns the
// path together with both private keys, so tests can assert which entry a kid
// selects.
func writeJWKSet(t *testing.T) (path string, priv1, priv2 *rsa.PrivateKey) {
	t.Helper()
	priv1 = generateRSAKey(t)
	priv2 = generateDistinctRSAKey(t)
	path = writeJWKSetFile(t, "jwks.json",
		jose.JSONWebKey{Key: &priv1.PublicKey, KeyID: "key-1"},
		jose.JSONWebKey{Key: &priv2.PublicKey, KeyID: "key-2"},
	)
	return path, priv1, priv2
}

func TestLoadKeyForKID_SelectsMatchingSetEntry(t *testing.T) {
	path, priv1, priv2 := writeJWKSet(t)

	loaded, err := loadKeyForKID(path, "key-2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv2.PublicKey.N) != 0 {
		t.Error("kid \"key-2\" did not select the second key in the JWK Set")
	}
	if rsaPub.N.Cmp(priv1.PublicKey.N) == 0 {
		t.Error("kid selection returned the first key instead of the requested one")
	}
}

func TestLoadKeyForKID_EmptyKIDUsesFirstKey(t *testing.T) {
	path, priv1, _ := writeJWKSet(t)

	loaded, err := loadKeyForKID(path, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv1.PublicKey.N) != 0 {
		t.Error("empty kid must fall back to the first key in the JWK Set")
	}
}

func TestLoadKeyForKID_UnknownKIDFailsClosed(t *testing.T) {
	path, _, _ := writeJWKSet(t)

	if _, err := loadKeyForKID(path, "no-such-kid"); err == nil {
		t.Fatal("expected an error when no JWK Set entry matches the kid")
	} else if !strings.Contains(err.Error(), "no-such-kid") {
		t.Errorf("error should name the unmatched kid, got %v", err)
	}
}

// A single JWK is returned regardless of the token's kid: the historical
// behavior is preserved and verification fails naturally on a genuine mismatch.
func TestLoadKeyForKID_SingleJWKIgnoresKID(t *testing.T) {
	priv := generateRSAKey(t)
	path := writeJWKFile(t, "jwk.json", &priv.PublicKey, "the-only-key")

	loaded, err := loadKeyForKID(path, "some-other-kid")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := loaded.(*rsa.PublicKey); !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
}

func TestClassifyKeyArg(t *testing.T) {
	keyPath := writeTextKeyFile(t, "secret.txt", "a-symmetric-secret")

	tests := []struct {
		name   string
		keyStr string
		want   keySource
	}{
		{name: "raw prefix", keyStr: "raw:my-secret", want: keySourceLiteral},
		{name: "existing file", keyStr: keyPath, want: keySourceFile},
		{name: "base64", keyStr: base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), want: keySourceBase64},
		{name: "neither file nor base64", keyStr: "not-a-file-and-not-base64!!!", want: keySourceUnusable},
		{
			// The raw: prefix wins even when a file of that name exists, so
			// the classification matches loadKey's precedence.
			name:   "raw prefix beats an existing file",
			keyStr: "raw:" + keyPath,
			want:   keySourceLiteral,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyKeyArg(tt.keyStr); got != tt.want {
				t.Errorf("classifyKeyArg(%q) = %d, want %d", tt.keyStr, got, tt.want)
			}
		})
	}

	// A directory can hold no key material. It gets its own classification so
	// it neither reports as a key file nor degrades into a base64 reading of
	// its own path text, which would be a nonsense interpretation of a path
	// the user clearly meant as a key file.
	t.Run("directory is classified as a directory", func(t *testing.T) {
		if got := classifyKeyArg(filepath.Dir(keyPath)); got != keySourceDirectory {
			t.Errorf("a directory must classify as keySourceDirectory, got %d", got)
		}
	})
}

// A directory passed as --key must say so, not be reinterpreted as base64 of
// its own path or reported as unsupported key material.
func TestLoadKey_RejectsDirectory(t *testing.T) {
	dir := t.TempDir()

	loaded, err := loadKey(dir)
	if err == nil {
		t.Fatalf("directory accepted as a %T key", loaded)
	}
	for _, want := range []string{dir, "directory"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "base64") {
		t.Errorf("a directory must not be reported as a base64 reading, got %v", err)
	}
}

// An "oct" JWK carries a symmetric secret, so it must pass the same empty-key
// gate as raw: and hmac:. {"kty":"oct","k":""} otherwise yields an empty HMAC
// key, and every attacker knows the empty secret.
func TestLoadKeyForKID_RejectsEmptyOctJWK(t *testing.T) {
	tests := []struct {
		name string
		data string
		kid  string
	}{
		{
			name: "single JWK",
			data: `{"kty":"oct","k":""}`,
		},
		{
			name: "first entry of a JWK Set",
			data: `{"keys":[{"kty":"oct","kid":"a","k":""}]}`,
		},
		{
			name: "kid-selected entry of a JWK Set",
			data: `{"keys":[{"kty":"oct","kid":"a","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzJieXRlcyE"},{"kty":"oct","kid":"b","k":""}]}`,
			kid:  "b",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTextKeyFile(t, "oct.jwk", tt.data)

			loaded, err := loadKeyForKID(path, tt.kid)
			if err == nil {
				t.Fatalf("empty oct JWK accepted as a %T key", loaded)
			}
			if !errors.Is(err, errEmptyKey) {
				t.Errorf("expected errEmptyKey, got %v", err)
			}
			// The material parsed as a JWK, so the rejection is final: it
			// must not degrade into the "pass it as hmac:<file>" hint, which
			// would turn the JWK's own JSON text into a secret.
			if strings.Contains(err.Error(), "hmac:") {
				t.Errorf("empty oct JWK must not suggest the hmac: fallback, got %v", err)
			}
		})
	}
}

// The gate must not break ordinary oct JWKs: a non-empty secret still loads as
// the symmetric key bytes it encodes.
func TestLoadKeyForKID_AcceptsOctJWK(t *testing.T) {
	secret := []byte("a-32-byte-symmetric-test-secret!")
	path := writeTextKeyFile(t, "oct.jwk", `{"keys":[{"kty":"oct","kid":"a","k":"`+
		base64.RawURLEncoding.EncodeToString(secret)+`"}]}`)

	loaded, err := loadKeyForKID(path, "a")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	symKey, ok := loaded.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", loaded)
	}
	if !bytes.Equal(symKey, secret) {
		t.Errorf("expected the encoded secret, got %q", symKey)
	}
}

// --- public key material must never degrade into a symmetric secret --------
//
// Public keys are published values. If key material jwtd cannot parse fell
// back to raw symmetric bytes, anyone who knows the key file's contents could
// sign an HS256 token that verifies. These formats must fail closed instead.

func TestLoadKey_SSHPublicKeys(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	rsaKey := generateRSAKey(t)
	edLine := sshAuthorizedLine(t, edPub, "victim@host")

	tests := []struct {
		name     string
		contents string
		inline   bool
		check    func(t *testing.T, key any)
	}{
		{name: "openssh ed25519", contents: edLine + "\n", check: wantEd25519(edPub)},
		{name: "openssh rsa", contents: sshAuthorizedLine(t, &rsaKey.PublicKey, "") + "\n", check: func(t *testing.T, key any) {
			if k, ok := key.(*rsa.PublicKey); !ok || !k.Equal(&rsaKey.PublicKey) {
				t.Errorf("loaded %T, want the RSA public key", key)
			}
		}},
		{name: "openssh ecdsa p256", contents: sshAuthorizedLine(t, &generateECKeyOn(t, elliptic.P256()).PublicKey, "") + "\n", check: wantCurve(elliptic.P256())},
		{name: "openssh ecdsa p384", contents: sshAuthorizedLine(t, &generateECKeyOn(t, elliptic.P384()).PublicKey, "") + "\n", check: wantCurve(elliptic.P384())},
		{name: "openssh ecdsa p521", contents: sshAuthorizedLine(t, &generateECKeyOn(t, elliptic.P521()).PublicKey, "") + "\n", check: wantCurve(elliptic.P521())},
		{
			name:     "authorized_keys with options, comments, and blank lines",
			contents: "# deploy key\n\n" + `command="/bin/true",no-pty ` + edLine + "\n\n",
			check:    wantEd25519(edPub),
		},
		{
			name: "rfc4716 armor with a continued header",
			contents: "---- BEGIN SSH2 PUBLIC KEY ----\n" +
				"Comment: \"256-bit ED25519, \\\n" +
				"continued\"\n" +
				wrapAt70(sshBlobBase64(t, edPub)) +
				"---- END SSH2 PUBLIC KEY ----\n",
			check: wantEd25519(edPub),
		},
		{name: "base64-encoded line passed inline", contents: base64.StdEncoding.EncodeToString([]byte(edLine)), inline: true, check: wantEd25519(edPub)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arg := tt.contents
			if !tt.inline {
				arg = writeTextKeyFile(t, "id_key.pub", tt.contents)
			}
			key, err := loadKey(arg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if _, isSecret := key.([]byte); isSecret {
				t.Fatalf("SSH public key loaded as an HMAC secret")
			}
			tt.check(t, key)
		})
	}
}

func TestLoadKey_RejectsUnsupportedSSHKeys(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}

	skBlob := append(append(sshWireString([]byte("sk-ssh-ed25519@openssh.com")), sshWireString(edPub)...), sshWireString([]byte("ssh:"))...)
	// x/crypto no longer marshals DSA keys, so the ssh-dss blob is built by
	// hand: the type followed by the p, q, g, and y mpints.
	dssBlob := sshWireString([]byte("ssh-dss"))
	for _, mpint := range [][]byte{{0x7f}, {0x7f}, {0x02}, {0x03}} {
		dssBlob = append(dssBlob, sshWireString(mpint)...)
	}
	offCurve := make([]byte, 65)
	offCurve[0] = 4
	offCurve[1], offCurve[33] = 1, 1
	offCurveBlob := append(append(sshWireString([]byte("ecdsa-sha2-nistp256")), sshWireString([]byte("nistp256"))...), sshWireString(offCurve)...)

	tests := []struct {
		name     string
		contents string
		want     string
	}{
		{"two keys in one file", sshAuthorizedLine(t, edPub, "a") + "\n" + sshAuthorizedLine(t, otherPub, "b") + "\n", "holds 2 SSH public keys"},
		{"dsa", "ssh-dss " + base64.StdEncoding.EncodeToString(dssBlob) + "\n", "ssh-dss"},
		{"malformed line beside a valid key", sshAuthorizedLine(t, edPub, "a") + "\nssh-ed25519 AAAAnotakey\n", "SSH"},
		{"security key", "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(skBlob) + "\n", "sk-ssh-ed25519@openssh.com"},
		{"certificate", sshCertificateLine(t, edPub, edPriv) + "\n", "certificate"},
		{"off-curve ecdsa point", "ecdsa-sha2-nistp256 " + base64.StdEncoding.EncodeToString(offCurveBlob) + "\n", "SSH"},
		{"truncated ed25519 blob", sshPublicKeyLine("ssh-ed25519", edPub[:5], "") + "\n", "SSH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := loadKey(writeTextKeyFile(t, "id_key.pub", tt.contents))
			if err == nil {
				t.Fatalf("accepted as a %T key", key)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "hmac:") {
				t.Errorf("an SSH key must never be steered toward hmac:, got: %v", err)
			}
		})
	}
}

func TestLoadKey_OpenSSHPrivateKeyHint(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshaling OpenSSH private key: %v", err)
	}
	_, err = loadKey(writeTempFile(t, "id_ed25519", pem.EncodeToMemory(block)))
	if err == nil || !strings.Contains(err.Error(), "is an OpenSSH private key") {
		t.Fatalf("err = %v, want the OpenSSH private key hint", err)
	}
	if strings.Contains(err.Error(), "hmac:") {
		t.Errorf("a private key must not be steered toward hmac:, got: %v", err)
	}
}

// Key material stored base64-encoded in a file must be decoded like an inline
// key argument, so the same bytes cannot mean an RSA key inline and a
// symmetric secret in a file.
func TestLoadKey_Base64KeyMaterialInFileParsesAsKey(t *testing.T) {
	priv := generateRSAKey(t)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(der)

	wrapped := strings.Builder{}
	for i := 0; i < len(encoded); i += 64 {
		wrapped.WriteString(encoded[i:min(i+64, len(encoded))])
		wrapped.WriteString("\n")
	}

	tests := []struct {
		name     string
		contents string
	}{
		{name: "single line", contents: encoded + "\n"},
		{name: "wrapped at 64 columns", contents: wrapped.String()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTextKeyFile(t, "key.b64", tt.contents)

			loaded, err := loadKey(path)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			rsaPub, ok := loaded.(*rsa.PublicKey)
			if !ok {
				t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
			}
			if rsaPub.N.Cmp(priv.PublicKey.N) != 0 {
				t.Error("loaded key does not match original")
			}
		})
	}
}

// An empty key is known to every attacker, so it must never become an HMAC
// secret. A failed key conversion writing a zero-byte file is the realistic
// way to end up here.
func TestLoadKey_RejectsEmptyKeyMaterial(t *testing.T) {
	t.Run("empty file", func(t *testing.T) {
		path := writeTextKeyFile(t, "empty.pem", "")

		loaded, err := loadKey(path)
		if err == nil {
			t.Fatalf("empty key file accepted as a %T key", loaded)
		}
		if !strings.Contains(err.Error(), "is empty") {
			t.Errorf("expected an empty-key error, got: %v", err)
		}
	})

	t.Run("whitespace-only secret file", func(t *testing.T) {
		path := writeTextKeyFile(t, "blank.key", "\n\n")

		loaded, err := loadKey("hmac:" + path)
		if err == nil {
			t.Fatalf("whitespace-only secret file accepted as a %T key", loaded)
		}
		if !strings.Contains(err.Error(), "empty") {
			t.Errorf("expected an empty-key error, got: %v", err)
		}
	})

	t.Run("empty secret file", func(t *testing.T) {
		path := writeTextKeyFile(t, "empty.key", "")

		loaded, err := loadKey("hmac:" + path)
		if err == nil {
			t.Fatalf("empty secret file accepted as a %T key", loaded)
		}
		if !strings.Contains(err.Error(), "empty") {
			t.Errorf("expected an empty-key error, got: %v", err)
		}
	})

	t.Run("raw prefix with no secret", func(t *testing.T) {
		loaded, err := loadKey("raw:")
		if err == nil {
			t.Fatalf("empty raw secret accepted as a %T key", loaded)
		}
		if !strings.Contains(err.Error(), "empty") {
			t.Errorf("expected an empty-key error, got: %v", err)
		}
	})
}

// Opaque secrets must keep working: the base64 decoding added for encoded key
// material must not reinterpret a symmetric secret that happens to look like
// base64.
func TestLoadKey_Base64LookingSecretFileStaysLiteral(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("a-32-byte-symmetric-test-secret!"))
	path := writeTextKeyFile(t, "secret.b64", secret+"\n")

	loaded, err := loadKey("hmac:" + path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	symKey, ok := loaded.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", loaded)
	}
	if string(symKey) != secret {
		t.Errorf("expected the literal file contents, got %q", symKey)
	}
}

func TestLoadKey_JWKFromBase64(t *testing.T) {
	priv := generateRSAKey(t)
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "test-b64"}
	data, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("marshaling JWK: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(data)

	loaded, err := loadKey(b64)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rsaPub, ok := loaded.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", loaded)
	}
	if rsaPub.N.Cmp(priv.PublicKey.N) != 0 {
		t.Error("loaded key from base64 JWK does not match original")
	}
}

func TestLoadKeyForToken_JWKSetDisambiguatesByUseAndAlg(t *testing.T) {
	keySig := generateRSAKey(t)
	keyEnc := generateDistinctRSAKey(t)
	keyOther := generateDistinctRSAKey(t)

	t.Run("shared kid disambiguates by use", func(t *testing.T) {
		path := writeJWKSetFile(t, "jwks.json",
			jose.JSONWebKey{Key: &keyEnc.PublicKey, KeyID: "shared", Use: "enc"},
			jose.JSONWebKey{Key: &keySig.PublicKey, KeyID: "shared", Use: "sig"},
		)

		loadedSig, err := loadKeyForToken(nil, path, keySelector{kid: "shared", use: "sig", alg: "RS256"})
		if err != nil {
			t.Fatalf("loading sig key: %v", err)
		}
		if loadedSig.(*rsa.PublicKey).N.Cmp(keySig.PublicKey.N) != 0 {
			t.Error("expected sig key when use=sig")
		}

		loadedEnc, err := loadKeyForToken(nil, path, keySelector{kid: "shared", use: "enc", alg: "RSA-OAEP-256"})
		if err != nil {
			t.Fatalf("loading enc key: %v", err)
		}
		if loadedEnc.(*rsa.PublicKey).N.Cmp(keyEnc.PublicKey.N) != 0 {
			t.Error("expected enc key when use=enc")
		}
	})

	t.Run("shared kid disambiguates by alg", func(t *testing.T) {
		path := writeJWKSetFile(t, "jwks.json",
			jose.JSONWebKey{Key: &keyOther.PublicKey, KeyID: "shared", Use: "sig", Algorithm: "PS256"},
			jose.JSONWebKey{Key: &keySig.PublicKey, KeyID: "shared", Use: "sig", Algorithm: "RS256"},
		)

		loaded, err := loadKeyForToken(nil, path, keySelector{kid: "shared", use: "sig", alg: "RS256"})
		if err != nil {
			t.Fatalf("loading key: %v", err)
		}
		if loaded.(*rsa.PublicKey).N.Cmp(keySig.PublicKey.N) != 0 {
			t.Error("expected RS256 key when alg=RS256")
		}
	})

	t.Run("omitted use or alg beats conflicting value", func(t *testing.T) {
		path := writeJWKSetFile(t, "jwks.json",
			jose.JSONWebKey{Key: &keyEnc.PublicKey, KeyID: "shared", Use: "enc", Algorithm: "RSA-OAEP-256"},
			jose.JSONWebKey{Key: &keySig.PublicKey, KeyID: "shared"},
		)

		loaded, err := loadKeyForToken(nil, path, keySelector{kid: "shared", use: "sig", alg: "RS256"})
		if err != nil {
			t.Fatalf("loading key: %v", err)
		}
		if loaded.(*rsa.PublicKey).N.Cmp(keySig.PublicKey.N) != 0 {
			t.Error("expected entry omitting use/alg to beat conflicting entry")
		}
	})

	t.Run("empty kid prefers matching use and alg", func(t *testing.T) {
		path := writeJWKSetFile(t, "jwks.json",
			jose.JSONWebKey{Key: &keyEnc.PublicKey, KeyID: "k-enc", Use: "enc", Algorithm: "RSA-OAEP-256"},
			jose.JSONWebKey{Key: &keySig.PublicKey, KeyID: "k-sig", Use: "sig", Algorithm: "RS256"},
		)

		loaded, err := loadKeyForToken(nil, path, keySelector{use: "sig", alg: "RS256"})
		if err != nil {
			t.Fatalf("loading key: %v", err)
		}
		if loaded.(*rsa.PublicKey).N.Cmp(keySig.PublicKey.N) != 0 {
			t.Error("expected sig key even without kid")
		}
	})

	t.Run("all conflicting falls back to first candidate", func(t *testing.T) {
		path := writeJWKSetFile(t, "jwks.json",
			jose.JSONWebKey{Key: &keyEnc.PublicKey, KeyID: "shared", Use: "enc", Algorithm: "RSA-OAEP"},
			jose.JSONWebKey{Key: &keyOther.PublicKey, KeyID: "shared", Use: "enc", Algorithm: "RSA-OAEP-256"},
		)

		loaded, err := loadKeyForToken(nil, path, keySelector{kid: "shared", use: "sig", alg: "RS256"})
		if err != nil {
			t.Fatalf("loading key: %v", err)
		}
		if loaded.(*rsa.PublicKey).N.Cmp(keyEnc.PublicKey.N) != 0 {
			t.Error("expected deterministic fallback to first candidate when none match")
		}
	})

	t.Run("unknown kid still fails closed", func(t *testing.T) {
		path := writeJWKSetFile(t, "jwks.json",
			jose.JSONWebKey{Key: &keySig.PublicKey, KeyID: "k-sig", Use: "sig", Algorithm: "RS256"},
		)

		if _, err := loadKeyForToken(nil, path, keySelector{kid: "missing", use: "sig", alg: "RS256"}); !errors.Is(err, errKIDNotFound) {
			t.Fatalf("expected errKIDNotFound, got %v", err)
		}
	})

	t.Run("empty oct still fails closed when use and alg match", func(t *testing.T) {
		path := writeTextKeyFile(t, "oct.jwk", `{"keys":[{"kty":"oct","kid":"a","use":"sig","alg":"HS256","k":""}]}`)

		if _, err := loadKeyForToken(nil, path, keySelector{kid: "a", use: "sig", alg: "HS256"}); !errors.Is(err, errEmptyKey) {
			t.Fatalf("expected errEmptyKey, got %v", err)
		}
	})
}

func TestLoadKey_BareSSHWireBlob(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	blob := sshBlobBase64(t, pub)

	// The base64 field of a .pub line on its own, inline and in a file. It
	// must load as the public key, never be steered toward a symmetric form.
	for name, arg := range map[string]string{
		"inline": blob,
		"file":   writeTextKeyFile(t, "blob.txt", blob+"\n"),
	} {
		t.Run(name, func(t *testing.T) {
			key, err := loadKey(arg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantEd25519(pub)(t, key)
		})
	}
}

func TestLoadKey_SSHTypeComesFromTheKeyNotTheOptions(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	line := `command="echo ssh-dss here" ` + sshAuthorizedLine(t, pub, "") + "\n"
	key, err := loadKey(writeTextKeyFile(t, "authorized_keys", line))
	if err != nil {
		t.Fatalf("a valid ed25519 key with ssh-dss inside an option was rejected: %v", err)
	}
	wantEd25519(pub)(t, key)
}

func TestLoadKey_SSHErrorWording(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	dssBlob := sshWireString([]byte("ssh-dss"))
	for _, mpint := range [][]byte{{0x7f}, {0x7f}, {0x02}, {0x03}} {
		dssBlob = append(dssBlob, sshWireString(mpint)...)
	}
	skBlob := append(append(sshWireString([]byte("sk-ssh-ed25519@openssh.com")), sshWireString(pub)...), sshWireString([]byte("ssh:"))...)
	offCurve := make([]byte, 65)
	offCurve[0] = 4
	offCurve[1], offCurve[33] = 1, 1
	offCurveBlob := append(append(sshWireString([]byte("ecdsa-sha2-nistp256")), sshWireString([]byte("nistp256"))...), sshWireString(offCurve)...)

	tests := []struct {
		name     string
		contents string
		want     []string
		notWant  []string
	}{
		{"dsa in rfc4716 armor", "---- BEGIN SSH2 PUBLIC KEY ----\n" + wrapAt70(base64.StdEncoding.EncodeToString(dssBlob)) + "---- END SSH2 PUBLIC KEY ----\n", []string{"ssh-dss (DSA)"}, nil},
		{"stray line names its line number", sshAuthorizedLine(t, pub, "a") + "\nssh-ed25519 AAAAnotakey\n", []string{"line 2"}, []string{"ignored line"}},
		{"off-curve point reads once", "ecdsa-sha2-nistp256 " + base64.StdEncoding.EncodeToString(offCurveBlob) + "\n", []string{"(line 1: invalid curve point)"}, []string{"(line 1: is an"}},
		{"security key article", "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(skBlob) + "\n", []string{"is a security-key SSH key (sk-ssh-ed25519@openssh.com)"}, []string{"is a sk-"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadKey(writeTextKeyFile(t, "id_key.pub", tt.contents))
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, want it to contain %q", err, w)
				}
			}
			for _, nw := range tt.notWant {
				if strings.Contains(err.Error(), nw) {
					t.Errorf("err = %v, must not contain %q", err, nw)
				}
			}
		})
	}
}

func TestLoadKey_OpenSSHPrivateKeyHintCoversDecryption(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshaling OpenSSH private key: %v", err)
	}
	_, err = loadKey(writeTempFile(t, "id_ed25519", pem.EncodeToMemory(block)))
	for _, want := range []string{"to verify a JWS, pass the matching .pub file", "to decrypt a JWE"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to contain %q", err, want)
		}
	}
}

func TestLoadKey_InlineSSHLineHint(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	_, err = loadKey(sshAuthorizedLine(t, pub, "user@host"))
	if err == nil || !strings.Contains(err.Error(), "pass the path to its .pub file") {
		t.Fatalf("err = %v, want a hint to pass the .pub file path", err)
	}
}

// pipeKeyArg returns a key argument that can be read only once, as shell
// process substitution (--key <(curl ...)) produces.
func pipeKeyArg(t *testing.T, prefix string, data []byte) string {
	t.Helper()
	if _, err := os.Stat("/dev/fd"); err != nil {
		t.Skip("no /dev/fd on this platform")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s/dev/fd/%d", prefix, r.Fd())
}

// TestPipedKeyIsReadOnce: a key passed by process substitution is empty on a
// second read, so every signature, token, and diff side must share one read.
// The multi-signature case failed open: the empty read was taken for "this key
// does not apply", and the invalid second signature was skipped.
func TestPipedKeyIsReadOnce(t *testing.T) {
	good, forger := generateRSAKey(t), generateDistinctRSAKey(t)
	pem, err := os.ReadFile(writeRSAPublicKeyFile(t, &good.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	token := signJWT(t, good, jwt.MapClaims{"sub": "x"})

	t.Run("invalid second signature", func(t *testing.T) {
		multi := makeGeneralJWSJSON(t, []byte(`{"sub":"x"}`), []jwsEntry{
			{protected: map[string]any{"alg": "RS256"}, method: jwt.SigningMethodRS256, key: good},
			{protected: map[string]any{"alg": "RS256"}, method: jwt.SigningMethodRS256, key: forger},
		})
		out, _, err := runCLI(t, "--claim", "sub", "--key", pipeKeyArg(t, "", pem), multi)
		if !errors.Is(err, errInvalidSignature) || out != "" {
			t.Fatalf("out = %q, err = %v; want nothing and errInvalidSignature", out, err)
		}
	})
	t.Run("diff", func(t *testing.T) {
		if _, _, err := runDiffCLI(t, "--key", pipeKeyArg(t, "", pem), token, token); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("stream", func(t *testing.T) {
		out, stderr, err := runCLIWithStdin(t, token+"\n"+token+"\n", "--stream", "--claim", "sub", "--key", pipeKeyArg(t, "", pem))
		if err != nil || out != "x\nx\n" {
			t.Fatalf("out = %q, err = %v\n%s", out, err, stderr)
		}
	})
	t.Run("hmac secret file", func(t *testing.T) {
		secret := []byte("a-shared-secret")
		hs := signJWTWithHMAC(t, secret, jwt.MapClaims{"sub": "x"})
		if _, _, err := runDiffCLI(t, "--key", pipeKeyArg(t, "hmac:", secret), hs, hs); err != nil {
			t.Fatal(err)
		}
	})
}

// TestMultiSignature_UnusableKeyIsNotASkip: only a key that does not apply to
// an entry leaves it unchecked. A key the token names but jwtd cannot use must
// fail the token.
func TestMultiSignature_UnusableKeyIsNotASkip(t *testing.T) {
	key := generateRSAKey(t)
	pub, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "a"})
	if err != nil {
		t.Fatal(err)
	}
	set := writeTempFile(t, "set.json", []byte(`{"keys":[`+string(pub)+`,{"kty":"oct","kid":"b","k":""}]}`))
	multi := makeGeneralJWSJSON(t, []byte(`{"sub":"x"}`), []jwsEntry{
		{protected: map[string]any{"alg": "RS256", "kid": "a"}, method: jwt.SigningMethodRS256, key: key},
		{protected: map[string]any{"alg": "RS256", "kid": "b"}, method: jwt.SigningMethodRS256, key: key},
	})
	out, _, err := runCLI(t, "--claim", "sub", "--key", set, multi)
	if !errors.Is(err, errEmptyKey) || out != "" {
		t.Fatalf("out = %q, err = %v; want nothing and errEmptyKey", out, err)
	}
}

// TestLoadKey_JWKSetIgnoresUnusableEntries: RFC 7517 section 5 has consumers
// ignore entries they do not understand, so one new key type must not take the
// issuer's other keys down with it.
func TestLoadKey_JWKSetIgnoresUnusableEntries(t *testing.T) {
	key := generateECKey(t)
	pub, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "good"})
	if err != nil {
		t.Fatal(err)
	}
	const akp = `{"kty":"AKP","kid":"pq","alg":"ML-DSA-44","pub":"AAAA"}`
	const k256 = `{"kty":"EC","crv":"secp256k1","kid":"btc","x":"AAAA","y":"AAAA"}`
	set := writeTempFile(t, "set.json", []byte(`{"keys":[`+akp+`,`+k256+`,`+string(pub)+`]}`))

	for _, kid := range []string{"good", ""} {
		loaded, err := loadKeyForKID(set, kid)
		if err != nil {
			t.Fatalf("kid %q: %v", kid, err)
		}
		if got, ok := loaded.(*ecdsa.PublicKey); !ok || !got.Equal(&key.PublicKey) {
			t.Fatalf("kid %q: loaded %T, want the usable EC key", kid, loaded)
		}
	}

	// A kid naming an unusable entry must not fall back to another key.
	_, err = loadKeyForKID(set, "pq")
	if err == nil || !strings.Contains(err.Error(), `"pq"`) || strings.Contains(err.Error(), "hmac:") {
		t.Fatalf("err = %v, want an error naming the unusable entry without an hmac: hint", err)
	}
	if _, err := loadKeyForKID(set, "missing"); !errors.Is(err, errKIDNotFound) {
		t.Fatalf("err = %v, want errKIDNotFound", err)
	}
}

// TestLoadKey_JSONNeverGetsTheSymmetricHint: following "pass it as hmac:" for a
// published JWK Set would turn public bytes into a forgeable HMAC secret.
func TestLoadKey_JSONNeverGetsTheSymmetricHint(t *testing.T) {
	const akp = `{"kty":"AKP","kid":"pq","alg":"ML-DSA-44","pub":"AAAA"}`
	for name, data := range map[string]string{
		"unsupported JWK":       akp,
		"only unsupported keys": `{"keys":[` + akp + `]}`,
		"empty set":             `{"keys":[]}`,
		"truncated set":         `{"keys":[` + akp,
		"other JSON":            `{"jwks_uri":"https://issuer.example/jwks.json"}`,
		"set with a BOM":        "\ufeff" + `{"keys":[` + akp + `]}`,
		"base64 of a set":       base64.StdEncoding.EncodeToString([]byte(`{"keys":[` + akp + `]}`)),
		"base64 of other JSON":  base64.StdEncoding.EncodeToString([]byte(`{"jwks_uri":"x"}`)),
	} {
		t.Run(name, func(t *testing.T) {
			args := map[string]string{"file": writeTempFile(t, "key.json", []byte(data))}
			if strings.HasPrefix(name, "base64") {
				args["inline"] = data
			}
			for form, arg := range args {
				_, err := loadKey(arg)
				if err == nil {
					t.Fatalf("%s: loaded, want an error", form)
				}
				if strings.Contains(err.Error(), "symmetric") || strings.Contains(err.Error(), "hmac:") {
					t.Errorf("%s: err = %v, must not suggest a symmetric secret", form, err)
				}
			}
		})
	}
}

// TestLoadKeyForToken_JWKSetSkipsIncompatibleKeyTypes: a key that cannot carry
// the token's alg is never the right one, so without a kid or alg to go by it
// must not be picked ahead of one that can.
func TestLoadKeyForToken_JWKSetSkipsIncompatibleKeyTypes(t *testing.T) {
	rsaKey := generateRSAKey(t)
	p256, p384 := generateECKey(t), generateECKeyOn(t, elliptic.P384())
	secret := []byte("0123456789abcdef0123456789abcdef")
	set := writeJWKSetFile(t, "mixed.json",
		jose.JSONWebKey{Key: &rsaKey.PublicKey},
		jose.JSONWebKey{Key: &p384.PublicKey},
		jose.JSONWebKey{Key: &p256.PublicKey},
		jose.JSONWebKey{Key: secret},
	)
	for _, tt := range []struct {
		use, alg string
		want     any
	}{
		{"sig", "RS256", &rsaKey.PublicKey},
		{"sig", "ES256", &p256.PublicKey},
		{"sig", "ES384", &p384.PublicKey},
		{"sig", "HS256", secret},
		{"enc", "RSA-OAEP-256", &rsaKey.PublicKey},
		{"enc", "ECDH-ES+A256KW", &p384.PublicKey},
		{"enc", "A256KW", secret},
		{"enc", "dir", secret},
	} {
		t.Run(tt.use+" "+tt.alg, func(t *testing.T) {
			got, err := loadKeyForToken(nil, set, keySelector{use: tt.use, alg: tt.alg})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("selected %T, want %T", got, tt.want)
			}
		})
	}

	t.Run("no compatible key is still INVALID", func(t *testing.T) {
		rsaOnly := writeJWKSetFile(t, "rsa.json", jose.JSONWebKey{Key: &rsaKey.PublicKey})
		if err := verifySignature(io.Discard, makeJWT(`{"alg":"HS256"}`, `{}`, "c2ln"), rsaOnly); !errors.Is(err, errInvalidSignature) {
			t.Fatalf("err = %v, want errInvalidSignature", err)
		}
	})
}

// TestLoadKey_OpenSSLECParameters: `openssl ecparam -genkey` writes the curve
// in a block of its own before the key.
func TestLoadKey_OpenSSLECParameters(t *testing.T) {
	key := generateECKey(t)
	keyPEM, err := os.ReadFile(writeECKeyFile(t, key))
	if err != nil {
		t.Fatal(err)
	}
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	loaded, err := loadKey(writeTempFile(t, "ec.pem", append(params, keyPEM...)))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := loaded.(*ecdsa.PrivateKey); !ok || !got.Equal(key) {
		t.Fatalf("loaded %T, want the EC private key", loaded)
	}
}

// TestLoadKey_PEMNeverGetsTheSymmetricHint: a PEM block is a key or a
// certificate, never a shared secret, and may well be a published one.
func TestLoadKey_PEMNeverGetsTheSymmetricHint(t *testing.T) {
	for _, blockType := range []string{"PUBLIC KEY", "ENCRYPTED PRIVATE KEY", "EC PARAMETERS"} {
		_, err := loadKey(writePEMFile(t, "key.pem", blockType, []byte("unreadable")))
		if err == nil || strings.Contains(err.Error(), "hmac:") || !strings.Contains(err.Error(), blockType) {
			t.Errorf("%s: err = %v, want an error naming the block without an hmac: hint", blockType, err)
		}
	}
}

func TestDecodeBase64Key_AllVariants(t *testing.T) {
	want := []byte{0xfb, 0xff, 0xfe, 0x01} // needs both padding and the 62/63 alphabet
	for name, enc := range map[string]*base64.Encoding{
		"standard": base64.StdEncoding, "standard unpadded": base64.RawStdEncoding,
		"url": base64.URLEncoding, "url unpadded": base64.RawURLEncoding,
	} {
		if got, ok := decodeBase64Key([]byte(enc.EncodeToString(want))); !ok || !bytes.Equal(got, want) {
			t.Errorf("%s: got % x, %v", name, got, ok)
		}
	}
}

// TestLoadKey_ByteOrderMark: Windows PowerShell 5.1 writes a BOM with
// -Encoding utf8. It is not part of a key, so the key loads as the public key
// it is, never as a symmetric secret; an hmac: secret stays byte-exact.
func TestLoadKey_ByteOrderMark(t *testing.T) {
	const bom = "\ufeff"
	key := generateRSAKey(t)
	jwk, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(writeRSAPublicKeyFile(t, &key.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"jwk": string(jwk), "jwk set": `{"keys":[` + string(jwk) + `]}`, "pem": string(keyPEM), "base64": base64.StdEncoding.EncodeToString(jwk),
	} {
		loaded, err := loadKey(writeTempFile(t, "key", []byte(bom+data)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got, ok := loaded.(*rsa.PublicKey); !ok || !got.Equal(&key.PublicKey) {
			t.Errorf("%s: loaded %T", name, loaded)
		}
	}
	secret, err := loadKey("hmac:" + writeTempFile(t, "secret", []byte(bom+"secret")))
	if err != nil || !bytes.Equal(secret.([]byte), []byte(bom+"secret")) {
		t.Errorf("hmac: secret = %q, %v; must stay byte-exact", secret, err)
	}
}
