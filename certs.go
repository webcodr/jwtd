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
// that is not an array of strings. X5tS256Match and X5tMatch report whether the
// x5t#S256 / x5t headers match the leaf, and are nil when the header is absent
// or the leaf did not decode.
type certChain struct {
	Certs        []certSummary
	Note         string
	X5tS256Match *bool
	X5tMatch     *bool
}

// summarizeX5C decodes a header's x5c chain for display. It returns nil when the
// header has no x5c member. It never fails: header content has never made a
// decode fail, so an entry that is not a certificate becomes a summary with
// Err set, and an x5c that is not an array becomes a Note.
func summarizeX5C(header map[string]any) *certChain {
	raw, ok := header["x5c"]
	if !ok {
		return nil
	}
	entries, ok := raw.([]any)
	if !ok {
		return &certChain{Note: "x5c is not an array of base64-encoded certificates"}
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

	if leafDER != nil {
		if want, ok := header["x5t#S256"].(string); ok {
			sum := sha256.Sum256(leafDER)
			match := want == base64.RawURLEncoding.EncodeToString(sum[:])
			chain.X5tS256Match = &match
		}
		if want, ok := header["x5t"].(string); ok {
			sum := sha1.Sum(leafDER)
			match := want == base64.RawURLEncoding.EncodeToString(sum[:])
			chain.X5tMatch = &match
		}
	}
	return chain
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
