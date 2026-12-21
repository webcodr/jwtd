package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/ssh"
)

// errKIDNotFound marks a definitive failure: the material parsed as a JWK Set,
// but no entry matched the token's kid. It must not degrade into a generic
// "unsupported format" error or a base64/HMAC fallback attempt, so loadKeyForKID
// surfaces it as-is.
var errKIDNotFound = errors.New("kid not found in JWK Set")

// errEmptyKey marks empty symmetric key material. Like errKIDNotFound it is a
// definitive answer: the material parsed, it is simply unusable, so it must not
// degrade into a base64 retry or an "unsupported format" message that would
// point the user at a workaround for a key that is deliberately refused.
var errEmptyKey = errors.New("key is empty")

// errUnusableJWK marks JWK material that was recognized but holds no key jwtd
// can use: an unsupported key type or curve, or a malformed entry the token's
// kid names. It is definitive like the others: the material is usually a
// published key, so it must never be re-read as something else or reported with
// the symmetric-secret hint.
var errUnusableJWK = errors.New("JWK cannot be used")

// finalKeyError reports whether a parse failure is a definitive verdict on the
// key material rather than a reason to try the next reading. Every sentinel
// means the bytes were understood, so reinterpreting them can only pick a key
// the user did not mean.
func finalKeyError(err error) bool {
	var sshErr *sshKeyError
	return errors.Is(err, errKIDNotFound) || errors.Is(err, errEmptyKey) || errors.Is(err, errUnusableJWK) || errors.As(err, &sshErr)
}

// sshKeyError is an SSH public key jwtd recognized but cannot use: several keys
// in one file, a type with no JWS algorithm, or a malformed blob. It is final:
// understood-but-unusable material must not be re-read as base64 or reported
// with the symmetric-secret hint. Its message reads after the subject ("key
// file \"id.pub\" holds 2 SSH public keys; ..."), which the loader prefixes.
type sshKeyError struct{ msg string }

func (e *sshKeyError) Error() string { return e.msg }

// withSSHSubject names the input an sshKeyError is about, leaving every other
// error unchanged.
func withSSHSubject(err error, subject string) error {
	var sshErr *sshKeyError
	if errors.As(err, &sshErr) {
		return fmt.Errorf("%s %w", subject, err)
	}
	return err
}

// keySelector identifies which entry of a JWK Set matches the token being
// verified or decrypted. kid is the token's "kid" header ("" when absent), use
// is the expected JWK "use" ("sig" for JWS, "enc" for JWE), and alg is the
// token's "alg" header. Only JWK Set selection consults this; every other key
// form ignores it.
type keySelector struct {
	kid string
	use string
	alg string
}

// keyFiles remembers the outcome of every key file read during one run, so a
// key source is read exactly once however many signatures, layers, tokens, or
// diff sides use it. A key given by process substitution (--key <(curl ...)) is
// a pipe, which is empty on a second read. Read errors are remembered too: a
// key cannot be unusable for one signature and usable for the next.
//
// A nil *keyFiles reads the file every time.
type keyFiles struct {
	reads map[string]keyFileRead
}

type keyFileRead struct {
	data []byte
	err  error
}

func (f *keyFiles) readFile(path string) ([]byte, error) {
	if f == nil {
		return os.ReadFile(path)
	}
	if r, ok := f.reads[path]; ok {
		return r.data, r.err
	}
	data, err := os.ReadFile(path)
	if f.reads == nil {
		f.reads = map[string]keyFileRead{}
	}
	f.reads[path] = keyFileRead{data: data, err: err}
	return data, err
}

// loadKeyForToken resolves a key argument, selecting the entry that matches
// sel when the material is a JWK Set. Key files are read through files.
//
// Symmetric secrets must be requested explicitly, with "raw:<secret>" for a
// literal or "hmac:<file>" for a file of secret bytes. Everything else must
// parse as structured key material: JWK/JWK Set, PEM, DER, or an X.509
// certificate, read from a file path or from inline base64.
//
// The explicit prefixes are the security boundary. Inferring "symmetric
// secret" from "did not parse" made every unsupported key format forgeable: a
// public key is a published value, so anyone who knew its bytes could sign an
// HS256 token that verified against it. Unparseable material is now an error,
// so the failure direction is always closed no matter what format shows up.
func loadKeyForToken(files *keyFiles, keyStr string, sel keySelector) (any, error) {
	// The precedence lives in classifyKeyArg and is applied here, so the
	// reading the CLI reports is by construction the reading that happens.
	switch classifyKeyArg(keyStr) {
	case keySourceLiteral:
		return symmetricKey([]byte(strings.TrimPrefix(keyStr, "raw:")))
	case keySourceSecretFile:
		return loadSymmetricKeyFile(files, strings.TrimPrefix(keyStr, "hmac:"))
	case keySourceFile:
		return loadKeyFile(files, keyStr, sel)
	case keySourceBase64:
		return loadInlineKey(keyStr, sel)
	case keySourceDirectory:
		return nil, fmt.Errorf("key path %q is a directory, not a key file", keyStr)
	default:
		if isSSHPublicKey([]byte(keyStr)) {
			return nil, errors.New("key looks like an SSH public key line; pass the path to its .pub file instead")
		}
		return nil, fmt.Errorf("key is neither a valid file path nor base64-encoded data")
	}
}

// loadSymmetricKeyFile reads an explicit hmac: secret file. Keeping the secret
// bytes in a file rather than argv keeps them out of the process list, and
// covers binary secrets that cannot be passed as text.
func loadSymmetricKeyFile(files *keyFiles, path string) (any, error) {
	data, err := files.readFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading symmetric key file %q: %w", path, err)
	}
	// Text secrets get the trailing newline editors typically add trimmed;
	// binary key material is used byte-exact.
	if isTextKey(data) {
		data = bytes.TrimRight(data, "\r\n")
	}
	return symmetricKey(data)
}

// loadKeyFile parses structured key material from a file, falling back to
// base64-decoding its contents so a text file holding encoded key material
// means the same key as that material passed inline.
func loadKeyFile(files *keyFiles, path string, sel keySelector) (any, error) {
	data, err := files.readFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading key file %q: %w", path, err)
	}
	data = trimBOM(data)
	if len(data) == 0 {
		return nil, fmt.Errorf("key file %q is empty", path)
	}

	key, err := parseKeyData(data, sel)
	if err == nil {
		return key, nil
	}
	// The file parsed as JWK material; a kid miss or an empty secret is final,
	// not a reason to try base64 or fall through to the unsupported-format
	// error.
	if finalKeyError(err) {
		return nil, withSSHSubject(err, fmt.Sprintf("key file %q", path))
	}

	if isTextKey(data) {
		if decoded, ok := decodeBase64Key(bytes.TrimRight(data, "\r\n")); ok {
			key, err := parseKeyData(decoded, sel)
			if err == nil {
				return key, nil
			}
			if finalKeyError(err) {
				return nil, withSSHSubject(err, fmt.Sprintf("key file %q", path))
			}
		}
	}
	return nil, unsupportedKeyError(data, fmt.Sprintf("key file %q", path), "hmac:"+path)
}

// loadInlineKey parses base64/base64url key material given directly on the
// command line or in JWTD_KEY.
func loadInlineKey(keyStr string, sel keySelector) (any, error) {
	// classifyKeyArg only returns keySourceBase64 after decoding this same
	// argument, so the decode cannot fail here.
	decoded, _ := decodeBase64Key([]byte(keyStr))
	key, err := parseKeyData(decoded, sel)
	if err != nil {
		if finalKeyError(err) {
			return nil, withSSHSubject(err, "inline key")
		}
		return nil, unsupportedKeyError(decoded, "inline key", "raw:<secret> or hmac:<file>")
	}
	return key, nil
}

// unsupportedKeyError explains why key material was rejected and names the
// explicit form to use for a symmetric secret. An OpenSSH private key gets its
// own message: the matching .pub file, not hmac:, is the fix, and steering a
// private key toward a symmetric secret is exactly the wrong advice. (SSH
// public keys never reach here: they are parsed, or fail with a final
// sshKeyError.) JSON gets no symmetric hint either: it is most likely a JWK Set
// or another published document, and following the hint would turn public bytes
// into an HMAC secret anyone can sign with. The same goes for PEM, which holds
// a key or a certificate but never a shared secret.
func unsupportedKeyError(data []byte, subject, symmetricForm string) error {
	if block, _ := pem.Decode(data); block != nil && block.Type == "OPENSSH PRIVATE KEY" {
		return fmt.Errorf("%s is an OpenSSH private key, which is not supported; to verify a JWS, pass the matching .pub file; to decrypt a JWE, convert a copy to PEM (RSA or ECDSA keys: ssh-keygen -p -m PEM -f <copy>)", subject)
	}
	decoded, _ := decodeBase64Key(data)
	for _, candidate := range [][]byte{data, decoded} {
		if block, _ := pem.Decode(candidate); block != nil {
			return fmt.Errorf("%s holds a PEM %q block jwtd cannot read as a key", subject, block.Type)
		}
	}
	if isJSONObjectText(data) || isJSONObjectText(decoded) {
		return fmt.Errorf("%s is JSON, but not a JWK or JWK Set jwtd can use", subject)
	}
	return fmt.Errorf("%s is not PEM, DER, JWK, an X.509 certificate, or an SSH public key; if it holds a symmetric secret, pass it as %s", subject, symmetricForm)
}

// isJSONObjectText reports whether data opens like a JSON object, after an
// optional byte order mark. It does not require valid JSON, so a truncated JWK
// Set download counts. It only ever withholds a hint; it decides no key.
func isJSONObjectText(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(trimBOM(data)), []byte("{"))
}

// trimBOM drops a leading UTF-8 byte order mark, which Windows tools add when
// saving text. No structured key format starts with those bytes.
func trimBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte("\ufeff"))
}

// symmetricKey wraps opaque bytes used as a symmetric secret. Empty key
// material is rejected: it is never legitimate, and every attacker knows the
// empty secret, so accepting it would report forged HMAC tokens as valid.
func symmetricKey(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, errEmptyKey
	}
	return data, nil
}

// keySource describes how a key argument is read. It drives loadKeyForKID's
// dispatch, and the CLI reports it when the reading is not the obvious one, so
// a key silently taken as something other than what the user meant becomes
// visible.
type keySource int

const (
	// keySourceFile is an existing file, the unsurprising case.
	keySourceFile keySource = iota
	// keySourceLiteral is a raw: prefixed literal secret.
	keySourceLiteral
	// keySourceSecretFile is an hmac: prefixed symmetric key file.
	keySourceSecretFile
	// keySourceBase64 is inline base64/base64url key material.
	keySourceBase64
	// keySourceDirectory is an existing path that is a directory. It can never
	// hold key material, and must not fall through to a base64 reading of its
	// own path text, which would report a nonsense interpretation of a path
	// the user clearly meant as a key file.
	keySourceDirectory
	// keySourceUnusable is none of these, and loadKeyForKID will reject it.
	keySourceUnusable
)

// classifyKeyArg decides how a key argument is read: the explicit prefixes
// first, then an existing file, then base64. loadKeyForKID dispatches on this
// and the CLI narrates it, so the reported reading is the reading that happens
// rather than a second copy of the ladder that could drift from it. Existence
// is checked with Stat rather than a read, so classifying never consumes the
// key source.
func classifyKeyArg(keyStr string) keySource {
	if strings.HasPrefix(keyStr, "raw:") {
		return keySourceLiteral
	}
	if strings.HasPrefix(keyStr, "hmac:") {
		return keySourceSecretFile
	}
	if info, err := os.Stat(keyStr); err == nil {
		if info.IsDir() {
			return keySourceDirectory
		}
		return keySourceFile
	}
	if _, ok := decodeBase64Key([]byte(keyStr)); ok {
		return keySourceBase64
	}
	return keySourceUnusable
}

// decodeBase64Key decodes base64 or base64url key material, tolerating the
// line wrapping and surrounding whitespace that encoded keys pick up when they
// are stored in files or pasted between tools.
func decodeBase64Key(data []byte) ([]byte, bool) {
	compact := string(bytes.Join(bytes.Fields(data), nil))
	if compact == "" {
		return nil, false
	}
	// Both alphabets, each with and without padding: tools disagree on it.
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(compact); err == nil {
			return decoded, true
		}
	}
	return nil, false
}

// parseSSHKey loads the single SSH public key data holds. Every failure is a
// final sshKeyError.
func parseSSHKey(data []byte) (any, error) {
	keys, err := parseSSHPublicKeys(data)
	if err != nil {
		return nil, err
	}
	switch len(keys) {
	case 0:
		return nil, &sshKeyError{"is an SSH public key jwtd could not read"}
	case 1:
		return sshCryptoKey(keys[0])
	default:
		// SSH keys carry no kid to select by, unlike a JWK Set entry.
		return nil, &sshKeyError{fmt.Sprintf("holds %d SSH public keys; jwtd needs exactly one, the key the token was signed with", len(keys))}
	}
}

// parseSSHPublicKeys returns every key in the one-line OpenSSH form (id_*.pub,
// authorized_keys entries with options) or RFC 4716 armor. Blank lines and #
// comments are skipped; any other line must be a key that parses. That is
// stricter than ssh.ParseAuthorizedKey across a whole file, which silently
// skips lines it cannot read and would let one good key mask a bad one.
func parseSSHPublicKeys(data []byte) ([]ssh.PublicKey, error) {
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	lines := strings.Split(string(data), "\n")
	var keys []ssh.PublicKey
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "---- BEGIN "):
			key, next, err := parseRFC4716(lines, i)
			if err != nil {
				return nil, err
			}
			keys = append(keys, key)
			i = next
		default:
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return nil, sshLineError(line, i+1)
			}
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// parseRFC4716 reads the RFC 4716 armor block starting at lines[start] and
// returns its key and the index of the END line. Header lines are "Tag: value"
// and continue onto the next line while they end in a backslash; the base64
// body follows them.
func parseRFC4716(lines []string, start int) (ssh.PublicKey, int, error) {
	var body strings.Builder
	inHeader, continued := true, false
	for i := start + 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		switch {
		case strings.HasPrefix(line, "---- END "):
			blob, err := base64.StdEncoding.DecodeString(body.String())
			if err != nil {
				return nil, 0, &sshKeyError{fmt.Sprintf("is an SSH public key jwtd could not read: RFC 4716 body: %v", err)}
			}
			key, err := parseSSHBlob(blob)
			if err != nil {
				return nil, 0, err
			}
			return key, i, nil
		case continued:
			continued = strings.HasSuffix(line, "\\")
		case inHeader && strings.Contains(line, ":"):
			continued = strings.HasSuffix(line, "\\")
		default:
			inHeader = false
			body.WriteString(line)
		}
	}
	return nil, 0, &sshKeyError{"is an SSH public key jwtd could not read: RFC 4716 armor has no END line"}
}

// sshLineError explains why a one-line key did not parse. The type is taken
// from the field pair isSSHPublicKey verifies (a key-type word followed by a
// blob that really opens with that type), never from the first word that looks
// like a type: an authorized_keys option such as command="... ssh-dss ..." must
// not decide what the key is.
func sshLineError(line string, lineNo int) error {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if isSSHKeyType([]byte(fields[i])) && sshBlobHasType([]byte(fields[i+1]), []byte(fields[i])) {
			if fields[i] == "ssh-dss" {
				return errSSHDSA
			}
			blob, _ := base64.StdEncoding.DecodeString(fields[i+1])
			if _, err := ssh.ParsePublicKey(blob); err != nil {
				return &sshKeyError{fmt.Sprintf("is an SSH public key jwtd could not read (line %d: %s)", lineNo, sshCause(err))}
			}
		}
	}
	return &sshKeyError{fmt.Sprintf("is an SSH public key jwtd could not read (line %d is not a valid SSH public key)", lineNo)}
}

// isSSHWireBlob reports whether data is a bare SSH wire-format public key: a
// big-endian length followed by a key-type name jwtd recognizes. A DER key
// opens with 0x30 and JSON, PEM, and text with printable bytes, so none of them
// can be mistaken for one.
func isSSHWireBlob(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	n := binary.BigEndian.Uint32(data[:4])
	if n == 0 || n > 64 || int(n) > len(data)-4 {
		return false
	}
	return isSSHKeyType(data[4 : 4+n])
}

// parseSSHBlob parses one SSH wire-format public key. ssh-dss is named by its
// wire type before parsing, since x/crypto no longer reads DSA at all.
func parseSSHBlob(blob []byte) (ssh.PublicKey, error) {
	if len(blob) >= 4 {
		n := binary.BigEndian.Uint32(blob[:4])
		if int(n) <= len(blob)-4 && string(blob[4:4+n]) == "ssh-dss" {
			return nil, errSSHDSA
		}
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, &sshKeyError{fmt.Sprintf("is an SSH public key jwtd could not read (%s)", sshCause(err))}
	}
	return key, nil
}

// sshCause renders an x/crypto parse error without the library's "ssh: "
// prefix, so it reads as part of jwtd's own message.
func sshCause(err error) string {
	return strings.TrimPrefix(err.Error(), "ssh: ")
}

// errSSHDSA names a DSA key, which x/crypto no longer parses and which has no
// JWS algorithm in any case.
var errSSHDSA = &sshKeyError{"is an ssh-dss (DSA) SSH key, which cannot verify a JWS: DSA has no JWS algorithm"}

// sshCryptoKey converts a parsed SSH key into the standard library public key
// jwtd verifies with. Only the types with a JWS algorithm are accepted:
// ssh-rsa (RS*/PS*), ecdsa-sha2-nistp256/384/521 (ES256/384/512), and
// ssh-ed25519 (EdDSA).
func sshCryptoKey(k ssh.PublicKey) (any, error) {
	if cert, ok := k.(*ssh.Certificate); ok {
		return nil, &sshKeyError{fmt.Sprintf("is an SSH certificate (%s), which is not supported; pass the plain public key", cert.Type())}
	}
	if strings.HasPrefix(k.Type(), "sk-") {
		return nil, &sshKeyError{fmt.Sprintf("is a security-key SSH key (%s), which cannot verify a JWS: its signatures cover authenticator data, not the JWS signing input", k.Type())}
	}
	if cpk, ok := k.(ssh.CryptoPublicKey); ok {
		switch pub := cpk.CryptoPublicKey().(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
			return pub, nil
		}
	}
	return nil, &sshKeyError{fmt.Sprintf("is a %s SSH key, which cannot verify a JWS", k.Type())}
}

// isSSHPublicKey reports whether data holds an SSH public key: either the
// one-line OpenSSH format ("ssh-ed25519 AAAA... comment", as found in
// id_*.pub and authorized_keys) or the RFC 4716 armor, whose BEGIN marker
// uses four dashes and so is not a PEM marker.
func isSSHPublicKey(data []byte) bool {
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		line = bytes.TrimPrefix(line, []byte{0xef, 0xbb, 0xbf})
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, []byte("---- BEGIN ")) {
			return true
		}

		// authorized_keys entries may carry options before the key type, so
		// every adjacent field pair is considered.
		fields := bytes.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if isSSHKeyType(fields[i]) && sshBlobHasType(fields[i+1], fields[i]) {
				return true
			}
		}
	}
	return false
}

func isSSHKeyType(field []byte) bool {
	name := string(field)
	switch name {
	case "ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-ed448":
		return true
	}
	return strings.HasPrefix(name, "ecdsa-sha2-") ||
		strings.HasPrefix(name, "sk-ssh-") ||
		strings.HasPrefix(name, "sk-ecdsa-") ||
		strings.HasSuffix(name, "-cert-v01@openssh.com")
}

// sshBlobHasType reports whether a base64 SSH key blob opens with the given
// key type. The SSH wire format prefixes the type with its big-endian length,
// so this confirms the field pair really is a key rather than a secret that
// happens to start with a key-type word.
func sshBlobHasType(blob, keyType []byte) bool {
	decoded, err := base64.StdEncoding.DecodeString(string(blob))
	if err != nil || len(decoded) < 4 {
		return false
	}
	length := binary.BigEndian.Uint32(decoded[:4])
	if length > uint32(len(decoded)-4) {
		return false
	}
	return bytes.Equal(decoded[4:4+length], keyType)
}

// isTextKey reports whether key file content looks like a text secret
// (printable ASCII) rather than binary key material.
func isTextKey(data []byte) bool {
	for _, b := range data {
		if (b < 0x20 || b > 0x7e) && b != '\n' && b != '\r' && b != '\t' {
			return false
		}
	}
	return true
}

// parseKeyData attempts to parse key data as JWK, JWK Set, PEM, or DER encoded
// key material. Supports both private and public keys. For a JWK Set, sel
// selects the matching key (kid first, then use/alg disambiguation).
func parseKeyData(data []byte, sel keySelector) (any, error) {
	data = trimBOM(data)

	// Try JWK / JWK Set (JSON-based formats).
	if key, err := parseJWK(data, sel); err == nil {
		return key, nil
	} else if finalKeyError(err) {
		// The data is valid JWK material: the kid simply did not match, or the
		// selected entry holds an empty secret. Either is a final answer, not
		// a reason to reinterpret the bytes as PEM/DER.
		return nil, err
	}

	// Try PEM decoding.
	block, rest := pem.Decode(data)
	// openssl ecparam -genkey writes the curve in a block of its own before the
	// key, which names it again.
	for block != nil && block.Type == "EC PARAMETERS" {
		block, rest = pem.Decode(rest)
	}
	if block != nil {
		return parseDERKey(block.Bytes, block.Type)
	}

	// Try raw DER parsing.
	if key, ok := parseAnyDER(data); ok {
		return key, nil
	}

	// Try SSH public keys (id_*.pub, authorized_keys, RFC 4716, or the bare
	// wire blob that is the base64 field of a .pub line). They become standard
	// library public keys, never symmetric secrets, so the key-type allowlist
	// in verifyLoadedKeySignature applies to them unchanged. The bare blob
	// matters most: without this it fell through to the "pass it as hmac:"
	// hint, and following that hint would turn a published key into a
	// forgeable secret.
	if isSSHWireBlob(data) {
		key, err := parseSSHBlob(data)
		if err != nil {
			return nil, err
		}
		return sshCryptoKey(key)
	}
	if isSSHPublicKey(data) {
		return parseSSHKey(data)
	}

	// The rejection is phrased by unsupportedKeyError, which is the single
	// place that knows the user-facing subject and the symmetric-form hint.
	return nil, fmt.Errorf("unrecognized key format")
}

// parseAnyDER tries every supported DER encoding, private keys first and then
// public ones, reporting whether any of them accepted the bytes. It backs both
// the raw-DER path and the fallback for an unrecognized PEM block type, so the
// set of understood encodings is defined once.
func parseAnyDER(der []byte) (any, bool) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return key, true
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, true
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, true
	}
	if key, err := x509.ParsePKIXPublicKey(der); err == nil {
		return key, true
	}
	if key, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return key, true
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		return cert.PublicKey, true
	}
	return nil, false
}

// parseDERKey parses DER-encoded key bytes based on the PEM block type.
// Supports both private and public key PEM block types.
func parseDERKey(der []byte, blockType string) (any, error) {
	switch blockType {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(der)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(der)
	case "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(der)
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(der)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(der)
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	default:
		if key, ok := parseAnyDER(der); ok {
			return key, nil
		}
		return nil, fmt.Errorf("unable to parse key from PEM block type %q", blockType)
	}
}

// parseJWK attempts to parse data as a JWK (JSON Web Key) or JWK Set. For a JWK
// Set, sel.kid selects the entries whose "kid" matches the token (a kid that
// matches nothing is an error rather than a silent fallback), and sel.use /
// sel.alg disambiguate when multiple entries remain.
//
// Entries of a set that jwtd cannot use are ignored, as RFC 7517 section 5 asks,
// so one new key type does not disable the issuer's other keys. A kid that names
// such an entry is an error, never a reason to pick a different key.
func parseJWK(data []byte, sel keySelector) (any, error) {
	// Try single JWK.
	var jwk jose.JSONWebKey
	jwkErr := json.Unmarshal(data, &jwk)
	if jwkErr == nil && jwk.Key != nil {
		return jwkKey(jwk)
	}

	// Try JWK Set ({"keys": [...]}).
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &jwks); err == nil && len(jwks.Keys) > 0 {
		return parseJWKSet(jwks.Keys, sel)
	}

	if id, ok := identifyJWK(data); ok && jwkErr != nil {
		return nil, fmt.Errorf("%w (kid %q): %w", errUnusableJWK, id, jwkErr)
	}
	return nil, fmt.Errorf("not a valid JWK or JWK Set")
}

// parseJWKSet parses the entries of a JWK Set one by one and returns the key
// sel selects among those jwtd can use.
func parseJWKSet(entries []json.RawMessage, sel keySelector) (any, error) {
	var candidates []jose.JSONWebKey
	var unusable error
	for _, entry := range entries {
		var jwk jose.JSONWebKey
		err := json.Unmarshal(entry, &jwk)
		if err == nil && jwk.Key == nil {
			err = errors.New("the entry holds no key")
		}
		kid := jwk.KeyID
		if err != nil {
			kid, _ = identifyJWK(entry)
		}
		if sel.kid != "" && kid != sel.kid {
			continue
		}
		if err != nil {
			if unusable == nil {
				unusable = fmt.Errorf("%w (kid %q): %w", errUnusableJWK, kid, err)
			}
			continue
		}
		candidates = append(candidates, jwk)
	}
	switch {
	case len(candidates) > 0:
		return jwkKey(selectJWK(candidates, sel))
	case unusable != nil:
		return nil, unusable
	default:
		return nil, fmt.Errorf("%w (kid %q)", errKIDNotFound, sel.kid)
	}
}

// identifyJWK reports whether data is a JSON object with a "kty" member, which
// is what makes it a JWK, and returns its kid ("" when absent or not a string).
// It reads entries go-jose rejects.
func identifyJWK(data []byte) (kid string, ok bool) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return "", false
	}
	kid, _ = m["kid"].(string)
	_, ok = m["kty"]
	return kid, ok
}

// selectJWK picks the best-matching entry from candidates (already filtered by
// kid when one was specified). Keys whose type cannot carry the token's alg go
// first: use and alg are optional metadata, so without that a set mixing key
// types could yield an RSA key for an ES256 token and report a good signature as
// INVALID. The rest is narrowed on use ("sig" / "enc") and then on alg. When no
// key fits, the choice is unchanged and verification rejects it.
func selectJWK(candidates []jose.JSONWebKey, sel keySelector) jose.JSONWebKey {
	var fitting []jose.JSONWebKey
	for _, k := range candidates {
		if keyFitsAlg(k.Key, sel) {
			fitting = append(fitting, k)
		}
	}
	if len(fitting) > 0 {
		candidates = fitting
	}
	candidates = narrowJWKs(candidates, sel.use, func(k jose.JSONWebKey) string { return k.Use })
	candidates = narrowJWKs(candidates, sel.alg, func(k jose.JSONWebKey) string { return k.Algorithm })
	return candidates[0]
}

// keyFitsAlg reports whether a key's type can be used with the token's alg. It
// only ranks JWK Set entries; verifyLoadedKeySignature and go-jose decide
// whether the chosen key is acceptable. An alg it does not know fits any key.
func keyFitsAlg(key any, sel keySelector) bool {
	if sel.alg == "" {
		return true
	}
	pub := publicKeyForVerification(key)
	if sel.use == "sig" {
		if ec, ok := pub.(*ecdsa.PublicKey); ok {
			// Each ES* alg is tied to one curve (RFC 7518 section 3.4).
			return sel.alg == map[int]string{256: "ES256", 384: "ES384", 521: "ES512"}[ec.Curve.Params().BitSize]
		}
		return slices.Contains(validMethodsForKey(pub), sel.alg)
	}
	_, isRSA := pub.(*rsa.PublicKey)
	_, isSecret := pub.([]byte)
	switch {
	case strings.HasPrefix(sel.alg, "RSA"):
		return isRSA
	case strings.HasPrefix(sel.alg, "ECDH-ES"):
		_, isEd25519 := pub.(ed25519.PublicKey)
		return !isRSA && !isSecret && !isEd25519
	case sel.alg == "dir", strings.HasPrefix(sel.alg, "PBES2-"),
		strings.HasPrefix(sel.alg, "A") && strings.HasSuffix(sel.alg, "KW"):
		return isSecret
	default:
		return true
	}
}

// narrowJWKs filters keys by one optional metadata attribute (such as use or
// alg) while preserving a deterministic fallback when only one key remains or
// no entry matches. Exact matches win; otherwise entries that omit the
// attribute are preferred over entries that explicitly carry a different one;
// otherwise the input slice is returned unchanged.
func narrowJWKs(keys []jose.JSONWebKey, want string, field func(jose.JSONWebKey) string) []jose.JSONWebKey {
	if want == "" || len(keys) <= 1 {
		return keys
	}
	var exact, compatible []jose.JSONWebKey
	for _, k := range keys {
		switch field(k) {
		case want:
			exact = append(exact, k)
		case "":
			compatible = append(compatible, k)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	if len(compatible) > 0 {
		return compatible
	}
	return keys
}

// jwkKey unwraps a parsed JWK into the key it holds. An "oct" JWK carries a
// symmetric secret, which go-jose hands back as a []byte, so it goes through
// symmetricKey like every other symmetric form: {"kty":"oct","k":""} otherwise
// yields an empty HMAC key, and the empty secret is known to everyone, so an
// HS256 token forged with it would verify. Every JWK path — single key,
// first-of-set, and the kid-selected entry — routes through here, so none of
// them can skip that gate.
func jwkKey(jwk jose.JSONWebKey) (any, error) {
	if secret, ok := jwk.Key.([]byte); ok {
		key, err := symmetricKey(secret)
		if err != nil {
			return nil, fmt.Errorf("oct JWK (kid %q): %w", jwk.KeyID, err)
		}
		return key, nil
	}
	return jwk.Key, nil
}
