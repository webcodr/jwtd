package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

// helper to build a JWT from raw JSON header/payload and a signature string.
func makeJWT(headerJSON, payloadJSON, sig string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return h + "." + p + "." + sig
}

func makeHMACJWTWithRawPayload(t *testing.T, payload string, key []byte) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	encodedPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	signingString := header + "." + encodedPayload
	signature, err := jwt.SigningMethodHS256.Sign(signingString, key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signingString + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// stripANSI removes ANSI escape sequences from a string for easier assertion.
func stripANSI(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == '\033' {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			i++ // skip the 'm'
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func assertEscapedControlRunes(t *testing.T, output []byte, controls ...rune) {
	t.Helper()
	for _, control := range controls {
		visible := fmt.Sprintf(`\u%04x`, control)
		if !bytes.Contains(output, []byte(visible)) {
			t.Errorf("output missing visible escape %q:\n%q", visible, output)
		}
		if encoded := []byte(string(control)); bytes.Contains(output, encoded) {
			t.Errorf("output contains literal UTF-8 control U+%04X (% x):\n%q", control, encoded, output)
		}
	}
}

// --- JWE helpers -------------------------------------------------------------

// sharedRSAKey generates the suite's default RSA key once. RSA generation
// dominates the suite's runtime and the key is only ever read, so tests that
// need "an RSA key" share this one.
var sharedRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

// generateRSAKey returns the shared RSA key pair. Use generateDistinctRSAKey
// when a test needs a second key that must differ from this one, such as the
// wrong-key cases.
func generateRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := sharedRSAKey()
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	return key
}

// generateDistinctRSAKey creates a fresh RSA key pair that differs from the
// shared one, for tests that need two keys at once.
func generateDistinctRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	return key
}

// encryptJWE creates a JWE compact serialization token encrypting the given plaintext.
func encryptJWE(t *testing.T, key *rsa.PrivateKey, plaintext []byte) string {
	t.Helper()
	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &key.PublicKey},
		nil,
	)
	if err != nil {
		t.Fatalf("creating encrypter: %v", err)
	}
	jwe, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypting: %v", err)
	}
	compact, err := jwe.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWE: %v", err)
	}
	return compact
}

// writeTempFile writes data to a file of the given name in a fresh temp
// directory and returns its path. Every helper that produces a key, key
// material, or certificate file goes through it, so temp-file handling and its
// failure message exist once.
func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

// writePEMFile PEM-encodes der under the given block type and writes it out.
func writePEMFile(t *testing.T, name, blockType string, der []byte) string {
	t.Helper()
	return writeTempFile(t, name, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
}

// writePublicKeyFile writes any public key as a PKIX "PUBLIC KEY" PEM file.
// MarshalPKIXPublicKey handles RSA, ECDSA, and Ed25519 alike, so the key types
// do not each need their own writer.
func writePublicKeyFile(t *testing.T, name string, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	return writePEMFile(t, name, "PUBLIC KEY", der)
}

// writeJWKFile marshals a single JWK and writes it to a temp file.
func writeJWKFile(t *testing.T, name string, key any, kid string) string {
	t.Helper()
	data, err := json.Marshal(jose.JSONWebKey{Key: key, KeyID: kid})
	if err != nil {
		t.Fatalf("marshaling JWK: %v", err)
	}
	return writeTempFile(t, name, data)
}

// writeJWKSetFile marshals a JWK Set and writes it to a temp file.
func writeJWKSetFile(t *testing.T, name string, keys ...jose.JSONWebKey) string {
	t.Helper()
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		t.Fatalf("marshaling JWK Set: %v", err)
	}
	return writeTempFile(t, name, data)
}

// writeKeyFile writes an RSA private key to a temp PEM file and returns the path.
func writeKeyFile(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	return writePEMFile(t, "test-key.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
}

// generateECKey creates a fresh ECDSA P-256 key pair for testing.
func generateECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating EC key: %v", err)
	}
	return key
}

// writeECKeyFile writes an ECDSA private key to a temp PEM file and returns the path.
func writeECKeyFile(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling EC key: %v", err)
	}
	return writePEMFile(t, "test-ec-key.pem", "EC PRIVATE KEY", der)
}

// symmetricKeyArg writes symmetric key bytes to a temp file and returns the
// hmac:<path> argument that asks jwtd to use them as a secret. Symmetric keys
// must be requested explicitly, so this is how tests pass one.
func symmetricKeyArg(t *testing.T, key []byte) string {
	t.Helper()
	return "hmac:" + writeSymmetricKeyFile(t, key)
}

// writeSymmetricKeyFile writes raw symmetric key bytes to a temp file and returns the path.
func writeSymmetricKeyFile(t *testing.T, key []byte) string {
	t.Helper()
	return writeTempFile(t, "test-sym-key.bin", key)
}

// encryptJWEGeneric creates a JWE compact serialization with the given algorithms and key.
func encryptJWEGeneric(t *testing.T, keyAlg jose.KeyAlgorithm, contentEnc jose.ContentEncryption, encryptionKey any, plaintext []byte) string {
	t.Helper()
	rcpt := jose.Recipient{Algorithm: keyAlg, Key: encryptionKey}
	enc, err := jose.NewEncrypter(contentEnc, rcpt, nil)
	if err != nil {
		t.Fatalf("creating encrypter (%s/%s): %v", keyAlg, contentEnc, err)
	}
	jwe, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypting (%s/%s): %v", keyAlg, contentEnc, err)
	}
	compact, err := jwe.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWE (%s/%s): %v", keyAlg, contentEnc, err)
	}
	return compact
}

// symmetricKeyForEnc returns a random symmetric key of the correct size for the
// given content encryption algorithm when used with direct key agreement.
func symmetricKeyForEnc(t *testing.T, enc jose.ContentEncryption) []byte {
	t.Helper()
	var size int
	switch enc {
	case jose.A128CBC_HS256:
		size = 32
	case jose.A192CBC_HS384:
		size = 48
	case jose.A256CBC_HS512:
		size = 64
	case jose.A128GCM:
		size = 16
	case jose.A192GCM:
		size = 24
	case jose.A256GCM:
		size = 32
	default:
		t.Fatalf("unknown content encryption: %s", enc)
	}
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generating symmetric key: %v", err)
	}
	return key
}

// --- public key loading ------------------------------------------------------

// writeRSAPublicKeyFile writes an RSA public key to a temp PEM file and returns the path.
func writeRSAPublicKeyFile(t *testing.T, key *rsa.PublicKey) string {
	t.Helper()
	return writePublicKeyFile(t, "test-rsa-pub.pem", key)
}

// writeECPublicKeyFile writes an ECDSA public key to a temp PEM file and returns the path.
func writeECPublicKeyFile(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	return writePublicKeyFile(t, "test-ec-pub.pem", key)
}

func writeRSACertificateFiles(t *testing.T, key *rsa.PrivateKey) (pemPath, derPath string, pemBytes []byte) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "jwtd test certificate"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}

	dir := t.TempDir()
	pemPath = filepath.Join(dir, "test-cert.pem")
	derPath = filepath.Join(dir, "test-cert.der")
	pemBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(pemPath, pemBytes, 0600); err != nil {
		t.Fatalf("writing PEM certificate: %v", err)
	}
	if err := os.WriteFile(derPath, der, 0600); err != nil {
		t.Fatalf("writing DER certificate: %v", err)
	}
	return pemPath, derPath, pemBytes
}

// --- JWE algorithm-coverage assertions ---------------------------------------

// assertOutputContains checks that every wanted substring appears in the
// color-stripped output. All misses are collected and reported together, so a
// regression that drops a whole section names every value it took with it
// without repeating the output per miss.
func assertOutputContains(t *testing.T, out string, wants ...string) {
	t.Helper()
	plain := stripANSI(out)
	var missing []string
	for _, want := range wants {
		if !strings.Contains(plain, want) {
			missing = append(missing, strconv.Quote(want))
		}
	}
	if len(missing) > 0 {
		t.Errorf("output missing %s:\n%s", strings.Join(missing, ", "), plain)
	}
}

// assertJWEHeaderOnly decodes a JWE without a key and asserts the header-only
// rendering: the protected header, the encrypted-part metadata, and the
// algorithm names the header is expected to carry.
func assertJWEHeaderOnly(t *testing.T, token string, wants ...string) {
	t.Helper()
	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertOutputContains(t, buf.String(), append([]string{"Protected Header", "Encrypted Content"}, wants...)...)
}

// assertJWEDecrypts decodes a JWE with the given key argument and asserts the
// decrypted payload section carries the expected values.
func assertJWEDecrypts(t *testing.T, token, keyArg string, wants ...string) {
	t.Helper()
	var buf bytes.Buffer
	if err := decodeAndPrintJWE(&buf, token, keyArg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertOutputContains(t, buf.String(), append([]string{"Decrypted Payload"}, wants...)...)
}

// randomSymmetricKey returns size random bytes for the AES key-wrapping
// algorithms, whose key length is fixed by the algorithm rather than derived
// from the content encryption (that is symmetricKeyForEnc's job).
func randomSymmetricKey(t *testing.T, size int) []byte {
	t.Helper()
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generating symmetric key: %v", err)
	}
	return key
}

// verifySignature parses a token, loads the key, and renders the signature
// verdict. Production code always has a parsedJWT and a loaded key in hand and
// calls printSignatureVerdict directly; this wrapper exists so the signature
// tests can work from a compact string and a key argument.
func verifySignature(w io.Writer, tokenStr, keyStr string) error {
	p, err := parseUnverifiedJWT(tokenStr)
	if err != nil {
		return fmt.Errorf("signature verification: %w", err)
	}
	kid, err := headerKID(p.header)
	if err != nil {
		return fmt.Errorf("signature verification: %w", err)
	}
	key, err := loadKeyForToken(nil, keyStr, keySelector{kid: kid, use: "sig", alg: p.method.Alg()})
	if err != nil {
		return fmt.Errorf("signature verification: error loading key: %w", err)
	}
	return printSignatureVerdict(w, p, key)
}

// verifyClaims parses a token and renders its claim verdict. Production code
// holds a parsedJWT at this point and calls printClaimsVerdict directly; this
// wrapper exists so the claim tests can work from a compact string.
func verifyClaims(w io.Writer, tokenStr string, c claimChecks) error {
	p, err := parseUnverifiedJWT(tokenStr)
	if err != nil {
		return err
	}
	return printClaimsVerdict(w, p.claims, c)
}

// loadKey resolves a key argument without a kid, the shape most key tests
// exercise. Production code always has a token header at this point and so
// always knows the kid/use/alg, which is why these wrappers live with the
// test helpers rather than in keys.go.
func loadKey(keyStr string) (any, error) {
	return loadKeyForToken(nil, keyStr, keySelector{})
}

func loadKeyForKID(keyStr, kid string) (any, error) {
	return loadKeyForToken(nil, keyStr, keySelector{kid: kid})
}

// --- JWS signature verification -----------------------------------------------

// signJWT creates a signed JWT with the given claims and RSA private key.
func signJWT(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signed
}

// signJWTWithHMAC creates a signed JWT using HMAC-SHA256 with the given
// symmetric key. It also stands in for an attacker who knows the bytes of a
// published key file, in the tests that assert such material is never accepted
// as an HMAC secret.
func signJWTWithHMAC(t *testing.T, key []byte, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signed
}

// signJWTWithHMACHeader signs with HMAC-SHA256 like signJWTWithHMAC, but lets
// the caller set extra header members — including ones RFC 7515 does not
// allow, such as a non-string "kid".
func signJWTWithHMACHeader(t *testing.T, key []byte, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	for k, v := range header {
		token.Header[k] = v
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signed
}

type failOnWriteWriter struct {
	failedWrite int
	writes      int
	err         error
}

func (w *failOnWriteWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failedWrite {
		return 0, w.err
	}
	return len(p), nil
}

// generateEd25519Key creates a fresh Ed25519 key pair for testing.
func generateEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	return priv
}

// writeEd25519KeyFile writes an Ed25519 private key to a temp PEM file and returns the path.
func writeEd25519KeyFile(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling Ed25519 key: %v", err)
	}
	return writePEMFile(t, "test-ed25519-key.pem", "PRIVATE KEY", der)
}

// signJWTWithEd25519 creates a signed JWT using Ed25519 with the given private key.
// sshWireString encodes a value in the SSH wire format: a big-endian length
// followed by the bytes.
func sshWireString(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// sshPublicKeyLine renders a public key in the one-line OpenSSH format, as
// found in id_*.pub and authorized_keys files. Only the wire-format key type
// prefix drives jwtd's detection, so body stands in for the remaining key
// material.
func sshPublicKeyLine(keyType string, body []byte, comment string) string {
	blob := append(sshWireString([]byte(keyType)), sshWireString(body)...)
	line := keyType + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	return line
}

// sshEd25519PublicKeyLine renders a real ed25519 public key exactly as
// ssh-keygen writes it to id_ed25519.pub.
func sshEd25519PublicKeyLine(pub ed25519.PublicKey, comment string) string {
	return sshPublicKeyLine("ssh-ed25519", pub, comment)
}

func writeTextKeyFile(t *testing.T, name, contents string) string {
	t.Helper()
	return writeTempFile(t, name, []byte(contents))
}

func signJWTWithEd25519(t *testing.T, key ed25519.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signed
}

// pinTime fixes timeNow for the duration of a test so the expired /
// not-yet-valid annotations are deterministic regardless of the wall clock.
func pinTime(t *testing.T, unix int64) {
	t.Helper()
	prev := timeNow
	timeNow = func() time.Time { return time.Unix(unix, 0) }
	t.Cleanup(func() { timeNow = prev })
}

// decodeJWTJSONMap runs decodeJWTJSON and returns the parsed object plus the
// error, so tests can assert on both the shape and the exit-driving error.
func decodeJWTJSONMap(t *testing.T, token, key string) (map[string]any, error) {
	t.Helper()
	var buf bytes.Buffer
	err := decodeJWTJSON(&buf, token, key, claimChecks{})

	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	dec.UseNumber()
	if derr := dec.Decode(&out); derr != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", derr, buf.String())
	}
	return out, err
}

// signJWTWithKID signs an RS256 JWT whose header names kid, for the tests that
// need a JWK Set lookup to miss.
func signJWTWithKID(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signed
}

// The wrappers below have no production caller since the token is opened into
// layers (layers.go); they are kept for the tests that start from a compact
// string or a loaded key.

// decodeAndPrint parses the JWT and prints header, payload, and signature.
// If keyStr is provided, the signature is verified against the given key.
func decodeAndPrint(w io.Writer, tokenStr, keyStr string) error {
	p, err := parseUnverifiedJWT(tokenStr)
	if err != nil {
		return err
	}
	return printParsedJWT(w, p, keyStr)
}

// printSignatureVerdict renders the signature verdict for an already-parsed
// token and an already-loaded key, and returns the errInvalidSignature sentinel
// on failure so the CLI exits nonzero. It takes the loaded key rather than the
// key argument so its caller can fail on an unusable key before printing
// anything.
func printSignatureVerdict(w io.Writer, p *parsedJWT, key any) error {
	valid, reason := verifyLoadedKeySignature(p, key)

	if !valid {
		if werr := printVerdict(w, "Signature", false, reason.Error()); werr != nil {
			return werr
		}
		return fmt.Errorf("%w: %v", errInvalidSignature, reason)
	}
	return printVerdict(w, "Signature", true, "")
}

// decodeAndPrintJWE parses a JWE token and prints its contents.
// If keyStr is provided, the token is decrypted and the plaintext payload is displayed.
// Otherwise, only the protected header and encrypted part metadata are shown.
func decodeAndPrintJWE(w io.Writer, tokenStr, keyStr string) error {
	jwe, header, err := parseJWE(tokenStr)
	if err != nil {
		return err
	}
	return decodeParsedJWEHuman(w, tokenStr, jwe, header, keyStr)
}

// decodeJWTJSON and decodeJWEJSON open a compact token with a single key and
// write it as JSON, for the tests written against the one-key API.
func decodeJWTJSON(w io.Writer, tokenStr, keyStr string, checks claimChecks) error {
	p, err := parseUnverifiedJWT(tokenStr)
	if err != nil {
		return err
	}
	l, err := openJWT(p, tokenKeys{decrypt: keyStr}, false)
	if err != nil {
		return err
	}
	return decodeLayerJSON(w, l, checks)
}

func decodeJWEJSON(w io.Writer, tokenStr, keyStr string) error {
	jwe, header, err := parseJWE(tokenStr)
	if err != nil {
		return err
	}
	l, err := openJWE(tokenStr, jwe, header, tokenKeys{decrypt: keyStr}, false)
	if err != nil {
		return err
	}
	return decodeLayerJSON(w, l, claimChecks{})
}

// verifyJWTSignature performs the cryptographic signature check and reports the
// outcome without printing anything, so both the human and --json paths share
// one verification. It returns valid=true on success; valid=false with a
// non-nil reason for a genuinely invalid signature; and a non-nil err only for
// hard failures (unparseable token, unusable key) that are not a verdict on the
// signature itself.
func verifyJWTSignature(p *parsedJWT, keyStr string) (valid bool, reason error, err error) {
	kid, err := headerKID(p.header)
	if err != nil {
		return false, nil, err
	}
	key, err := loadKeyForToken(nil, keyStr, keySelector{kid: kid, use: "sig", alg: p.method.Alg()})
	if err != nil {
		return false, nil, fmt.Errorf("error loading key: %w", err)
	}
	valid, reason = verifyLoadedKeySignature(p, key)
	return valid, reason, nil
}

// One-key human-output wrappers over openJWT/openJWE and the renderers, for
// the tests written against the single --key API. Production code opens the
// token in run() with both keys.

// decodeJWTHuman prints the decoded JWT and, when claim validation was
// requested, a Claims section after it. Both the signature check and the claim
// check run so their sections are shown together; the command exits nonzero if
// either fails, with the signature verdict taking precedence for the returned
// sentinel (both are suppressed by the top-level error printer).
func decodeJWTHuman(w io.Writer, tokenStr, keyStr string, checks claimChecks) error {
	p, err := parseUnverifiedJWT(tokenStr)
	if err != nil {
		return err
	}
	return decodeParsedJWTHuman(w, p, keyStr, checks)
}

func decodeParsedJWTHuman(w io.Writer, p *parsedJWT, keyStr string, checks claimChecks) error {
	l, err := openJWT(p, tokenKeys{decrypt: keyStr}, false)
	if err != nil {
		return err
	}
	return decodeLayerHuman(w, l, checks)
}

// printParsedJWT renders an already-parsed token, so callers that also need the
// claims (claim validation) or the header (signature verification) parse once
// and share the result instead of decoding the same segments again.
func printParsedJWT(w io.Writer, p *parsedJWT, keyStr string) error {
	// Opening resolves and applies the key before anything is written, so a
	// bad key argument fails with an error alone instead of three decoded
	// sections followed by one.
	l, err := openJWT(p, tokenKeys{decrypt: keyStr}, false)
	if err != nil {
		return err
	}
	return renderLayerHuman(w, newFormatter(), l)
}

func decodeParsedJWEHuman(w io.Writer, tokenStr string, jwe *jose.JSONWebEncryption, header map[string]any, keyStr string) error {
	// Opening decrypts before anything is printed, so an unusable key or a
	// failed decryption is reported alone instead of after a partial section.
	l, err := openJWE(tokenStr, jwe, header, tokenKeys{decrypt: keyStr}, false)
	if err != nil {
		return err
	}
	return renderLayerHuman(w, newFormatter(), l)
}

// sshAuthorizedLine renders a standard library public key as an OpenSSH
// one-line key, the way ssh-keygen writes id_*.pub.
func sshAuthorizedLine(t *testing.T, pub any, comment string) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("converting to an SSH public key: %v", err)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(sshPub)), "\n")
	if comment != "" {
		line += " " + comment
	}
	return line
}

// sshBlobBase64 returns the base64 SSH wire blob of a public key, as RFC 4716
// armor carries it.
func sshBlobBase64(t *testing.T, pub any) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("converting to an SSH public key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(sshPub.Marshal())
}

// wrapAt70 breaks base64 into the 70-character lines RFC 4716 armor uses.
func wrapAt70(s string) string {
	var b strings.Builder
	for len(s) > 70 {
		b.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	b.WriteString(s + "\n")
	return b.String()
}

// sshCertificateLine renders an OpenSSH user certificate for pub, self-signed
// by priv.
func sshCertificateLine(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("converting to an SSH public key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("creating SSH signer: %v", err)
	}
	cert := &ssh.Certificate{Key: sshPub, CertType: ssh.UserCert, ValidPrincipals: []string{"victim"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatalf("signing SSH certificate: %v", err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(cert)), "\n")
}

func generateECKeyOn(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	return key
}

func wantEd25519(pub ed25519.PublicKey) func(t *testing.T, key any) {
	return func(t *testing.T, key any) {
		t.Helper()
		if k, ok := key.(ed25519.PublicKey); !ok || !k.Equal(pub) {
			t.Errorf("loaded %T, want the Ed25519 public key", key)
		}
	}
}

func wantCurve(curve elliptic.Curve) func(t *testing.T, key any) {
	return func(t *testing.T, key any) {
		t.Helper()
		if k, ok := key.(*ecdsa.PublicKey); !ok || k.Curve != curve {
			t.Errorf("loaded %T, want an ECDSA public key on %s", key, curve.Params().Name)
		}
	}
}

// testCertChain is a two-certificate x5c chain with fixed validity windows: an
// RSA-2048 leaf for leaf.example (valid all of 2025), issued by a self-signed
// ECDSA P-256 root (valid 2024–2034).
type testCertChain struct {
	leafDER, rootDER []byte
	leafKey          *rsa.PrivateKey
}

func newTestCertChain(t *testing.T, leafCN string) testCertChain {
	t.Helper()
	rootKey := generateECKeyOn(t, elliptic.P256())
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "jwtd Test Root"},
		NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("creating root certificate: %v", err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parsing root certificate: %v", err)
	}

	leafKey := generateRSAKey(t)
	leafTmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(0x2a),
		Subject:        pkix.Name{CommonName: leafCN, Organization: []string{"jwtd"}},
		NotBefore:      time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:       time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:       []string{"leaf.example"},
		EmailAddresses: []string{"ops@leaf.example"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("creating leaf certificate: %v", err)
	}
	return testCertChain{leafDER: leafDER, rootDER: rootDER, leafKey: leafKey}
}

// x5c renders the chain as the header member carries it: standard base64 DER,
// leaf first.
func (c testCertChain) x5c() []any {
	return []any{base64.StdEncoding.EncodeToString(c.leafDER), base64.StdEncoding.EncodeToString(c.rootDER)}
}

// signJWTWithHeader signs an RS256 JWT with extra header members, such as an
// x5c chain.
func signJWTWithHeader(t *testing.T, key *rsa.PrivateKey, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	for k, v := range header {
		token.Header[k] = v
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}
	return signed
}

// selfSignedCertDER returns a self-signed RSA certificate built from tmpl, for
// tests that need unusual subjects, SANs, or validity windows.
func selfSignedCertDER(t *testing.T, tmpl *x509.Certificate) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	key := generateRSAKey(t)
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(1)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	return der, key
}
