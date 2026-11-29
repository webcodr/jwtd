package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"time"
)

// certSummary is one x5c entry in readable form, or the reason it is not a
// certificate (Err). It is display data only: the chain a token carries is
// never used to verify anything, because anyone can embed their own
// certificate.
type certSummary struct {
	Subject    string
	Issuer     string
	Serial     string
	NotBefore  time.Time
	NotAfter   time.Time
	PublicKey  string
	SANs       []string
	SHA256     string // the x5t#S256 form: base64url, no padding
	SelfIssued bool
	Err        string
}

// certChain is a header's x5c chain, leaf first. Note explains an x5c member
// that is empty or not an array. X5tS256 and X5t compare the x5t#S256 / x5t
// headers with the leaf, and are nil when that header is absent.
type certChain struct {
	Certs   []certSummary
	Note    string
	X5tS256 *thumbprintCheck
	X5t     *thumbprintCheck
}

// thumbprintCheck is the comparison of a thumbprint header with the leaf
// certificate. Problem is set, and Matches meaningless, when the comparison
// could not be made: the header is not a string, or the leaf did not decode.
type thumbprintCheck struct {
	Matches bool
	Problem string
}

// summarizeX5C decodes a header's x5c chain for display. It returns nil when the
// header has no x5c member. It never fails, so a malformed x5c never makes a JWS
// decode fail: an entry that is not a certificate becomes a summary with Err
// set, and an x5c that is empty or not an array becomes a Note. (A JWE is
// different: go-jose validates x5c itself while parsing the protected header,
// so a JWE with a malformed x5c fails in parseJWE before jwtd sees it; see
// TestDecodeJWE_MalformedX5CIsAParseError.)
func summarizeX5C(header map[string]any) *certChain {
	raw, ok := header["x5c"]
	if !ok {
		return nil
	}
	entries, ok := raw.([]any)
	if !ok {
		return &certChain{Note: "x5c is not an array of base64-encoded certificates"}
	}
	if len(entries) == 0 {
		return &certChain{Note: "x5c is empty"}
	}

	chain := &certChain{Certs: make([]certSummary, 0, len(entries))}
	var leafDER []byte
	for i, entry := range entries {
		summary, der := summarizeCert(entry)
		if i == 0 && summary.Err == "" {
			leafDER = der
		}
		chain.Certs = append(chain.Certs, summary)
	}

	chain.X5tS256 = checkThumbprint(header, "x5t#S256", leafDER, func(der []byte) []byte { sum := sha256.Sum256(der); return sum[:] })
	chain.X5t = checkThumbprint(header, "x5t", leafDER, func(der []byte) []byte { sum := sha1.Sum(der); return sum[:] })
	return chain
}

// checkThumbprint compares a thumbprint header with the leaf. It returns nil
// when the header is absent, and a check carrying a Problem when the
// comparison cannot be made, so a present header is never silently ignored.
func checkThumbprint(header map[string]any, name string, leafDER []byte, digest func([]byte) []byte) *thumbprintCheck {
	raw, present := header[name]
	if !present {
		return nil
	}
	want, ok := raw.(string)
	switch {
	case !ok:
		return &thumbprintCheck{Problem: "not a string"}
	case leafDER == nil:
		return &thumbprintCheck{Problem: "the leaf certificate did not decode"}
	}
	return &thumbprintCheck{Matches: want == base64.RawURLEncoding.EncodeToString(digest(leafDER))}
}

// summarizeCert decodes one x5c entry: standard base64 DER, as RFC 7515
// §4.1.6 requires (not base64url). It also returns the DER so the caller can
// compare the leaf against the thumbprint headers.
func summarizeCert(entry any) (certSummary, []byte) {
	text, ok := entry.(string)
	if !ok {
		return certSummary{Err: "not a base64 string"}, nil
	}
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return certSummary{Err: "not standard base64 (x5c entries are base64, not base64url)"}, nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return certSummary{Err: fmt.Sprintf("not a certificate: %v", err)}, nil
	}

	sum := sha256.Sum256(der)
	return certSummary{
		Subject:    cert.Subject.String(),
		Issuer:     cert.Issuer.String(),
		Serial:     cert.SerialNumber.Text(16),
		NotBefore:  cert.NotBefore.UTC(),
		NotAfter:   cert.NotAfter.UTC(),
		PublicKey:  describePublicKey(cert),
		SANs:       certSANs(cert),
		SHA256:     base64.RawURLEncoding.EncodeToString(sum[:]),
		SelfIssued: bytes.Equal(cert.RawSubject, cert.RawIssuer),
	}, der
}

func describePublicKey(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return cert.PublicKeyAlgorithm.String()
	}
}

func certSANs(cert *x509.Certificate) []string {
	var sans []string
	for _, name := range cert.DNSNames {
		sans = append(sans, "DNS:"+name)
	}
	for _, email := range cert.EmailAddresses {
		sans = append(sans, "email:"+email)
	}
	for _, ip := range cert.IPAddresses {
		sans = append(sans, "IP:"+ip.String())
	}
	for _, uri := range cert.URIs {
		sans = append(sans, "URI:"+uri.String())
	}
	return sans
}
