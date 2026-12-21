package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

// jwtJSON is the machine-readable form of a decoded JWT. Numbers are preserved
// exactly via json.Number, and timestamps are left as their raw claim values
// so consumers can do their own date math. signatureValid is present only when
// a key was supplied.
type jwtJSON struct {
	Header       map[string]any `json:"header"`
	Certificates []certJSON     `json:"certificates,omitempty"`
	Payload      any            `json:"payload"`
	// PayloadEncoding is "base64url" when the payload is not text (see
	// textOrBase64URL), and absent otherwise.
	PayloadEncoding string `json:"payloadEncoding,omitempty"`
	Signature       string `json:"signature"`
	SignatureValid  *bool  `json:"signatureValid,omitempty"`
	ClaimsValid     *bool  `json:"claimsValid,omitempty"`
}

// jweJSON is the machine-readable form of a JWE. Without a key it reports the
// protected header and the byte sizes of the encrypted parts; with a key it
// reports the decrypted payload instead.
//
// DecryptedPayload is a pointer so presence and content stay separate: a
// payload that decodes to the JSON literal null is a nil interface, which
// omitempty on a plain any field would drop — leaving output with neither
// encrypted nor decryptedPayload. A non-nil pointer is always emitted, so a
// null plaintext renders as "decryptedPayload": null and the field is absent
// only when no key was given.
//
// Nested is the token the plaintext decrypted to, in the same jwtJSON/jweJSON
// shape, so a consumer reads a signed-then-encrypted token's inner signature
// verdict and claims without decoding it again. DecryptedPayload keeps the
// compact string alongside it for consumers written before Nested existed.
// ClaimsValid is set on the top-level object only.
type jweJSON struct {
	Serialization      string                `json:"serialization,omitempty"`
	ProtectedHeader    map[string]any        `json:"protectedHeader"`
	UnprotectedHeader  map[string]any        `json:"unprotectedHeader,omitempty"`
	AAD                string                `json:"aad,omitempty"`
	AADEncoding        string                `json:"aadEncoding,omitempty"`
	Recipients         []jweJSONRecipientOut `json:"recipients,omitempty"`
	DecryptedRecipient *int                  `json:"decryptedRecipient,omitempty"`
	Certificates       []certJSON            `json:"certificates,omitempty"`
	Encrypted          *jweEncrypted         `json:"encrypted,omitempty"`
	DecryptedPayload   *any                  `json:"decryptedPayload,omitempty"`
	// DecryptedPayloadEncoding is as PayloadEncoding in jwtJSON.
	DecryptedPayloadEncoding string `json:"decryptedPayloadEncoding,omitempty"`
	Nested                   any    `json:"nested,omitempty"`
	ClaimsValid              *bool  `json:"claimsValid,omitempty"`
}

type jweEncrypted struct {
	// Nil for a multi-recipient JWE, where each recipient has its own
	// encrypted key (reported per recipient) and there is no single size.
	EncryptedKeyBytes *int `json:"encryptedKeyBytes,omitempty"`
	IVBytes           int  `json:"ivBytes"`
	CiphertextBytes   int  `json:"ciphertextBytes"`
	AuthTagBytes      int  `json:"authTagBytes"`
}

func intPtr(n int) *int { return &n }

// decodeLayerJSON writes an opened token as a single JSON object. Every key was
// applied when the token was opened, so this only encodes: signatureValid on
// each JWS layer that was verified, nested for a JWE whose plaintext is a token,
// and claimsValid on the top-level object when claim validation was requested.
// The claims validated are the innermost claims set; claims that cannot be
// reached make claimsValid false.
//
// A failing check still emits the JSON and then returns a sentinel
// (errInvalidSignature or errInvalidClaims) so the exit code matches the human
// path; an invalid signature at any depth takes precedence.
func decodeLayerJSON(w io.Writer, l *tokenLayer, checks claimChecks) error {
	return decodeLayerJSONWith(w, l, checks, writeJSON)
}

// decodeLayerNDJSON writes the same JSON object as decodeLayerJSON on a single
// line (NDJSON) for --stream --json.
func decodeLayerNDJSON(w io.Writer, l *tokenLayer, checks claimChecks) error {
	return decodeLayerJSONWith(w, l, checks, writeCompactJSON)
}

func decodeLayerJSONWith(w io.Writer, l *tokenLayer, checks claimChecks, writeFn func(io.Writer, any) error) error {
	top := layerJSON(l)

	var invalid error
	if f := l.signatureFailure(); f != nil {
		invalid = fmt.Errorf("%w: %s", errInvalidSignature, f.reason)
	}
	if reason := l.sdjwtBindingFailure(); reason != "" && invalid == nil {
		invalid = fmt.Errorf("%w: %s", errInvalidSDJWT, reason)
	}

	if checks.requested() {
		valid, reason := false, ""
		if claims, unreachable := l.claimsTarget(); unreachable != "" {
			reason = unreachable
		} else {
			var verr error
			valid, verr = validateClaimsSet(claims, checks)
			if !valid {
				reason = claimReason(verr)
			}
		}
		switch out := top.(type) {
		case *jwtJSON:
			out.ClaimsValid = &valid
		case *jwsJSONOut:
			out.ClaimsValid = &valid
		case *sdjwtJSON:
			out.ClaimsValid = &valid
		case *jweJSON:
			out.ClaimsValid = &valid
		}
		if !valid && invalid == nil {
			invalid = fmt.Errorf("%w: %s", errInvalidClaims, reason)
		}
	}

	if err := writeFn(w, top); err != nil {
		return err
	}
	return invalid
}

// certJSON is one x5c entry for --json. Times are RFC 3339 UTC strings:
// certificate validity is not a claim, so the raw-number rule for claims does
// not apply. The thumbprint matches are set on the leaf only, and only when the
// header carries x5t#S256 / x5t. An entry that is not a certificate carries only
// error; an x5c that is not an array is reported as a single such entry.
type certJSON struct {
	Subject          *string  `json:"subject,omitempty"`
	Issuer           *string  `json:"issuer,omitempty"`
	SerialNumber     string   `json:"serialNumber,omitempty"`
	NotBefore        string   `json:"notBefore,omitempty"`
	NotAfter         string   `json:"notAfter,omitempty"`
	PublicKey        string   `json:"publicKey,omitempty"`
	SANs             []string `json:"sans,omitempty"`
	SHA256Thumbprint string   `json:"sha256Thumbprint,omitempty"`
	X5tS256Matches   *bool    `json:"x5tS256Matches,omitempty"`
	X5tMatches       *bool    `json:"x5tMatches,omitempty"`
	Error            string   `json:"error,omitempty"`
}

func certificatesJSON(header map[string]any) []certJSON {
	chain := summarizeX5C(header)
	if chain == nil {
		return nil
	}
	if chain.Note != "" {
		return []certJSON{{Error: chain.Note}}
	}
	out := make([]certJSON, 0, len(chain.Certs))
	for i, c := range chain.Certs {
		if c.Err != "" {
			out = append(out, certJSON{Error: c.Err})
			continue
		}
		// Pointers, so a decoded certificate always carries subject and issuer,
		// even when its DN is empty (allowed when the SANs are critical), while
		// an error entry carries neither.
		subject, issuer := c.Subject, c.Issuer
		entry := certJSON{
			Subject:          &subject,
			Issuer:           &issuer,
			SerialNumber:     c.Serial,
			NotBefore:        c.NotBefore.Format(time.RFC3339),
			NotAfter:         c.NotAfter.Format(time.RFC3339),
			PublicKey:        c.PublicKey,
			SANs:             c.SANs,
			SHA256Thumbprint: c.SHA256,
		}
		if i == 0 {
			entry.X5tS256Matches = thumbprintMatch(chain.X5tS256)
			entry.X5tMatches = thumbprintMatch(chain.X5t)
		}
		out = append(out, entry)
	}
	return out
}

// thumbprintMatch reports a thumbprint comparison for --json, or nil when the
// header was absent or could not be compared.
func thumbprintMatch(c *thumbprintCheck) *bool {
	if c == nil || c.Problem != "" {
		return nil
	}
	match := c.Matches
	return &match
}

// layerJSON encodes one layer and, recursively, the token it decrypted to. It
// returns a *jwtJSON, *jwsJSONOut, *sdjwtJSON, or *jweJSON.
func layerJSON(l *tokenLayer) any {
	if l.jsonJWS != nil {
		return buildJSONJWSOut(l)
	}
	if l.sdjwt != nil {
		return buildSDJWTJSON(l)
	}
	if p := l.jws; p != nil {
		var payload any
		var encoding string
		if p.claims != nil {
			payload = map[string]any(p.claims)
		} else {
			payload, encoding = textOrBase64URL(p.rawPayload)
		}
		out := &jwtJSON{
			Header:          p.header,
			Certificates:    certificatesJSON(p.header),
			Payload:         payload,
			PayloadEncoding: encoding,
			Signature:       p.parts[2],
		}
		if l.sig != nil {
			valid := l.sig.valid
			out.SignatureValid = &valid
		}
		return out
	}

	out := &jweJSON{ProtectedHeader: l.header, Certificates: certificatesJSON(l.header)}
	if l.jweJSON != nil {
		out.Serialization = l.jweJSON.serialization
		out.UnprotectedHeader = l.jweJSON.unprotected
		// Protected and shared unprotected parameter names are disjoint, so
		// the union holds whichever of the two carries x5c.
		out.Certificates = certificatesJSON(jweRecipientHeader(l.header, l.jweJSON, -1))
		if l.jweJSON.aad != "" {
			out.AAD, out.AADEncoding = textOrBase64URL(l.jweJSON.aadBytes)
		}
		out.Recipients = jsonJWERecipientsOut(l.jweJSON)
		if l.decrypted && l.jweJSON.decryptedIdx >= 0 {
			idx := l.jweJSON.decryptedIdx
			out.DecryptedRecipient = &idx
		}
	}
	if !l.decrypted {
		if l.jweJSON != nil {
			out.Encrypted = jsonJWEParts(l.jweJSON)
		} else if parts, ok := jweEncryptedParts(l.jweToken); ok {
			out.Encrypted = &jweEncrypted{
				EncryptedKeyBytes: intPtr(base64URLLen(parts[1])),
				IVBytes:           base64URLLen(parts[2]),
				CiphertextBytes:   base64URLLen(parts[3]),
				AuthTagBytes:      base64URLLen(parts[4]),
			}
		}
		return out
	}
	payload, encoding := jsonPayloadValue(l.plaintext)
	out.DecryptedPayloadEncoding = encoding
	out.DecryptedPayload = &payload
	if l.nested != nil {
		out.Nested = layerJSON(l.nested)
	}
	return out
}

// jsonPayloadValue decodes a decrypted payload as JSON when possible so it nests
// as structured data, preserving exact numbers; otherwise it is returned as a
// string, with the encoding textOrBase64URL reports. Nested tokens therefore
// appear as their compact string form.
func jsonPayloadValue(plaintext []byte) (value any, encoding string) {
	var v any
	if err := decodeJSON(plaintext, &v); err == nil {
		return v, ""
	}
	return textOrBase64URL(plaintext)
}

// encodingBase64URL marks a JSON string that holds unpadded base64url.
const encodingBase64URL = "base64url"

// textOrBase64URL returns bytes as a JSON-safe string: as they are when they
// are valid UTF-8, with an empty encoding, else as base64url. encoding/json
// replaces each invalid byte with U+FFFD, which would silently lose binary
// payloads such as a wrapped key.
func textOrBase64URL(b []byte) (text, encoding string) {
	if utf8.Valid(b) {
		return string(b), ""
	}
	return base64.RawURLEncoding.EncodeToString(b), encodingBase64URL
}

// base64URLLen returns the decoded byte length of a base64url part, or -1 when
// the part is not valid base64url.
//
// The length is derived from the encoded text rather than by decoding it: the
// ciphertext of a JWE is unbounded, and this only ever reports its size. The
// accepted input matches base64.RawURLEncoding.DecodeString exactly — the
// unpadded base64url alphabet, with CR and LF skipped the way the standard
// decoder skips them, and a remainder of one character rejected as corrupt.
// Trailing bits are not checked, because RawURLEncoding is not strict either.
// TestBase64URLLenMatchesDecode holds the two to the same answers.
func base64URLLen(s string) int {
	n := 0
	for i := range len(s) {
		switch c := s[i]; {
		case c == '\r' || c == '\n':
			// Skipped by encoding/base64, so skipped here too.
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_':
			n++
		default:
			return -1
		}
	}
	if n%4 == 1 {
		return -1
	}
	return base64.RawURLEncoding.DecodedLen(n)
}

// writeJSON encodes v as indented JSON. json.Number values are written as their
// exact numeric literal, and encoding/json escapes control characters
// (including ESC), so the output is safe to print and to pipe into other tools.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encoding JSON output: %w", err)
	}
	return nil
}
