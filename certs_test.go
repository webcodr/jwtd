package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestSummarizeX5C(t *testing.T) {
	chain := newTestCertChain(t, "leaf.example")
	leafS256 := sha256.Sum256(chain.leafDER)
	leafS1 := sha1.Sum(chain.leafDER)
	s256 := base64.RawURLEncoding.EncodeToString(leafS256[:])

	t.Run("no x5c", func(t *testing.T) {
		if got := summarizeX5C(map[string]any{"alg": "RS256"}); got != nil {
			t.Fatalf("summarizeX5C = %+v, want nil", got)
		}
	})

	t.Run("two-certificate chain", func(t *testing.T) {
		got := summarizeX5C(map[string]any{"x5c": chain.x5c()})
		if got == nil || len(got.Certs) != 2 || got.Note != "" {
			t.Fatalf("summarizeX5C = %+v, want two certificates", got)
		}
		leaf, root := got.Certs[0], got.Certs[1]
		if !strings.Contains(leaf.Subject, "CN=leaf.example") || !strings.Contains(leaf.Issuer, "CN=jwtd Test Root") {
			t.Errorf("leaf subject/issuer = %q / %q", leaf.Subject, leaf.Issuer)
		}
		if leaf.PublicKey != "RSA 2048" || root.PublicKey != "ECDSA P-256" {
			t.Errorf("public keys = %q / %q, want RSA 2048 / ECDSA P-256", leaf.PublicKey, root.PublicKey)
		}
		if leaf.Serial != "2a" {
			t.Errorf("leaf serial = %q, want 2a", leaf.Serial)
		}
		if strings.Join(leaf.SANs, ",") != "DNS:leaf.example,email:ops@leaf.example" {
			t.Errorf("leaf SANs = %v", leaf.SANs)
		}
		if leaf.SHA256 != s256 {
			t.Errorf("leaf SHA256 = %q, want %q", leaf.SHA256, s256)
		}
		if !leaf.NotAfter.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("leaf NotAfter = %v", leaf.NotAfter)
		}
		if leaf.SelfIssued || !root.SelfIssued {
			t.Errorf("SelfIssued = %v / %v, want false / true", leaf.SelfIssued, root.SelfIssued)
		}
		if got.X5tS256 != nil || got.X5t != nil {
			t.Errorf("thumbprint checks set without x5t headers")
		}
	})

	t.Run("ed25519 key", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generating key: %v", err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ed"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatalf("creating certificate: %v", err)
		}
		got := summarizeX5C(map[string]any{"x5c": []any{base64.StdEncoding.EncodeToString(der)}})
		if got == nil || got.Certs[0].PublicKey != "Ed25519" {
			t.Fatalf("summarizeX5C = %+v, want an Ed25519 key", got)
		}
	})

	t.Run("x5c is not an array", func(t *testing.T) {
		got := summarizeX5C(map[string]any{"x5c": "nope"})
		if got == nil || got.Note == "" || len(got.Certs) != 0 {
			t.Fatalf("summarizeX5C = %+v, want a note and no certificates", got)
		}
	})

	t.Run("bad entries keep the good ones", func(t *testing.T) {
		urlEntry := base64.RawURLEncoding.EncodeToString(chain.rootDER)
		if !strings.ContainsAny(urlEntry, "-_") {
			t.Skip("random DER happened to encode without base64url-only characters")
		}
		got := summarizeX5C(map[string]any{"x5c": []any{base64.StdEncoding.EncodeToString(chain.leafDER), "not base64!", urlEntry, 42}})
		if got == nil || len(got.Certs) != 4 {
			t.Fatalf("summarizeX5C = %+v, want four entries", got)
		}
		if got.Certs[0].Err != "" {
			t.Errorf("valid leaf reported an error: %q", got.Certs[0].Err)
		}
		for i := 1; i < 4; i++ {
			if got.Certs[i].Err == "" {
				t.Errorf("entry %d decoded, want an error", i)
			}
		}
	})

	t.Run("thumbprint headers", func(t *testing.T) {
		got := summarizeX5C(map[string]any{
			"x5c":      chain.x5c(),
			"x5t#S256": s256,
			"x5t":      base64.RawURLEncoding.EncodeToString(leafS1[:]),
		})
		if got.X5tS256 == nil || !got.X5tS256.Matches || got.X5t == nil || !got.X5t.Matches {
			t.Fatalf("checks = %+v / %+v, want matches / matches", got.X5tS256, got.X5t)
		}
		got = summarizeX5C(map[string]any{"x5c": chain.x5c(), "x5t#S256": "AAAA"})
		if got.X5tS256 == nil || got.X5tS256.Matches || got.X5tS256.Problem != "" {
			t.Fatalf("X5tS256 = %+v, want a checked mismatch for a wrong thumbprint", got.X5tS256)
		}
	})
}
