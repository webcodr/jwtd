package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fatih/color"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func runDiffCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	prevNoColor := color.NoColor
	t.Cleanup(func() { color.NoColor = prevNoColor })

	cmd := newRootCommand()
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(append([]string{"diff"}, args...))
	err = cmd.Execute()
	return outBuf.String(), errBuf.String(), err
}

func decodeDiffJSONOut(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := decodeJSON([]byte(raw), &m); err != nil {
		t.Fatalf("decoding diff JSON output: %v\nraw:\n%s", err, raw)
	}
	return m
}

func TestDiff_IdenticalJWTs(t *testing.T) {
	tok := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"alice","exp":1767229200}`, "c2ln")

	out, stderr, err := runDiffCLI(t, "--color=never", tok, tok)
	if err != nil {
		t.Fatalf("unexpected error: %v (stderr: %s)", err, stderr)
	}
	if got := strings.TrimSpace(out); got != "No differences." {
		t.Fatalf("got %q, want %q", got, "No differences.")
	}

	// --exit-code still exits 0 when identical.
	_, _, err = runDiffCLI(t, "--color=never", "--exit-code", tok, tok)
	if err != nil {
		t.Fatalf("--exit-code on identical tokens returned error: %v", err)
	}

	// --all shows unchanged sections.
	out, _, err = runDiffCLI(t, "--color=never", "--all", tok, tok)
	if err != nil {
		t.Fatalf("--all error: %v", err)
	}
	assertOutputContains(t, out,
		"Header",
		`alg: "HS256"`,
		`typ: "JWT"`,
		"Payload",
		`sub: "alice"`,
		"exp: 2026-01-01T01:00:00Z (1767229200)",
		"Signature",
		"c2ln",
	)
}

func TestDiff_JWTChangesAddedRemovedNestedAndTimestamps(t *testing.T) {
	tokA := makeJWT(
		`{"alg":"RS256","kid":"key-1","typ":"JWT"}`,
		`{"sub":"alice","iat":1767225600,"exp":1767229200,"nbf":1767225600,"auth_time":1767225000,"updated_at":1767225600,"temp":true,"roles":["user"],"realm_access":{"roles":["user"],"unchanged":"yes"}}`,
		"sigA",
	)
	tokB := makeJWT(
		`{"alg":"RS256","kid":"key-2","typ":"JWT"}`,
		`{"sub":"alice","iat":1767229200,"exp":1767234600,"nbf":1767224700,"auth_time":1767225000,"updated_at":1767312000,"role":"admin","roles":["user","admin"],"realm_access":{"roles":["user","admin"],"tier":"pro","unchanged":"yes"}}`,
		"sigB",
	)

	out, _, err := runDiffCLI(t, "--color=never", tokA, tokB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	assertOutputContains(t, out,
		"Header",
		`~ kid: "key-1" -> "key-2"`,
		"Payload",
		"~ iat: 2026-01-01T00:00:00Z (1767225600) -> 2026-01-01T01:00:00Z (1767229200) (+1h)",
		"~ exp: 2026-01-01T01:00:00Z (1767229200) -> 2026-01-01T02:30:00Z (1767234600) (+1h30m)",
		"~ nbf: 2026-01-01T00:00:00Z (1767225600) -> 2025-12-31T23:45:00Z (1767224700) (-15m)",
		"~ updated_at: 2026-01-01T00:00:00Z (1767225600) -> 2026-01-02T00:00:00Z (1767312000) (+1d)",
		`+ role: "admin"`,
		"- temp: true",
		"~ roles:",
		`- ["user"]`,
		`+ ["user","admin"]`,
		"~ realm_access:",
		`+ tier: "pro"`,
		"Signature",
		"- sigA",
		"+ sigB",
	)

	// Unchanged claims are omitted by default.
	for _, omitted := range []string{`sub:`, `alg:`, `auth_time:`, `unchanged:`} {
		if strings.Contains(out, omitted) {
			t.Errorf("unchanged field %q should be omitted without --all:\n%s", omitted, out)
		}
	}

	// --exit-code returns errTokensDiffer (silenced by printExecutionError).
	_, _, err = runDiffCLI(t, "--color=never", "--exit-code", tokA, tokB)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("got err %v, want errTokensDiffer", err)
	}
	var errOut bytes.Buffer
	if err := printExecutionError(&errOut, err); err != nil {
		t.Fatalf("printExecutionError: %v", err)
	}
	if errOut.Len() != 0 {
		t.Errorf("errTokensDiffer should not print an Error: line, got %q", errOut.String())
	}
}

func TestDiff_OnlySignatureDiffers(t *testing.T) {
	tokA := makeJWT(`{"alg":"HS256"}`, `{"sub":"alice"}`, "sigA")
	tokB := makeJWT(`{"alg":"HS256"}`, `{"sub":"alice"}`, "sigB")

	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", tokA, tokB)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("got err %v, want errTokensDiffer", err)
	}
	if strings.Contains(out, "Header") || strings.Contains(out, "Payload") {
		t.Errorf("identical header/payload should not be shown:\n%s", out)
	}
	assertOutputContains(t, out, "Signature", "- sigA", "+ sigB")
}

func TestDiff_JSONOutputAndNullValuesAndExactNumbers(t *testing.T) {
	tokA := makeJWT(
		`{"alg":"HS256"}`,
		`{"big":9007199254740993,"exp":1767229200,"nullToVal":null,"valToNull":"x","removedNull":null,"sameNull":null}`,
		"sigA",
	)
	tokB := makeJWT(
		`{"alg":"HS256"}`,
		`{"big":9007199254740994,"exp":1767232800,"nullToVal":"y","valToNull":null,"addedNull":null,"sameNull":null}`,
		"sigA",
	)

	out, _, err := runDiffCLI(t, "--json", "--all", tokA, tokB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	doc := decodeDiffJSONOut(t, out)
	if doc["equal"] != false {
		t.Fatalf("equal = %v, want false", doc["equal"])
	}
	if doc["tokenA"] != "jwt" || doc["tokenB"] != "jwt" {
		t.Fatalf("token types = %v / %v", doc["tokenA"], doc["tokenB"])
	}

	payload, ok := doc["payload"].([]any)
	if !ok {
		t.Fatalf("payload is %T, want []any", doc["payload"])
	}
	byKey := map[string]map[string]any{}
	for _, entry := range payload {
		m := entry.(map[string]any)
		byKey[m["key"].(string)] = m
	}

	// Exact json.Number precision (> 2^53) preserved.
	if got := byKey["big"]["old"]; got != json.Number("9007199254740993") {
		t.Errorf("big.old = %#v, want 9007199254740993", got)
	}
	if got := byKey["big"]["new"]; got != json.Number("9007199254740994") {
		t.Errorf("big.new = %#v, want 9007199254740994", got)
	}

	// Timestamp raw numbers preserved alongside deltaSeconds.
	if got := byKey["exp"]["old"]; got != json.Number("1767229200") {
		t.Errorf("exp.old = %#v, want raw json.Number", got)
	}
	if got := byKey["exp"]["deltaSeconds"]; got != json.Number("3600") {
		t.Errorf("exp.deltaSeconds = %#v, want 3600", got)
	}

	// Null values must NOT be dropped by omitempty.
	for _, tc := range []struct {
		key   string
		field string
	}{
		{"nullToVal", "old"},
		{"valToNull", "new"},
		{"removedNull", "old"},
		{"addedNull", "new"},
		{"sameNull", "value"},
	} {
		entry := byKey[tc.key]
		val, present := entry[tc.field]
		if !present {
			t.Errorf("%s missing %q field (null was dropped): %#v", tc.key, tc.field, entry)
		}
		if val != nil {
			t.Errorf("%s.%s = %#v, want nil", tc.key, tc.field, val)
		}
	}
}

func TestDiff_TimestampDeltasAndTimezones(t *testing.T) {
	// Test >292 year delta (no time.Duration saturation), sub-second delta,
	// non-numeric timestamp, unrepresentable timestamp (1e400), and --tz.
	tokA := makeJWT(
		`{"alg":"HS256"}`,
		`{"exp":1767225600,"iat":1000,"nbf":1000.0,"auth_time":"not-a-number","updated_at":1e400}`,
		"sig",
	)
	tokB := makeJWT(
		`{"alg":"HS256"}`,
		`{"exp":33303225600,"iat":1000.5,"nbf":1000,"auth_time":"still-not","updated_at":2e400}`,
		"sig",
	)

	out, _, err := runDiffCLI(t, "--color=never", "--tz=America/New_York", tokA, tokB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertOutputContains(t, out,
		"2025-12-31T19:00:00-05:00 (1767225600)",
		"(+365000d)", // 1000 years = 31536000000s = 365000d (would overflow time.Duration!)
		"(+500ms)",   // sub-second delta
		"(0s)",       // 1000.0 -> 1000 (different literal, equal instant)
		`~ auth_time: "not-a-number" -> "still-not"`,
		"~ updated_at: 1e400 -> 2e400",
	)

	// --local and --tz cannot be combined.
	_, _, err = runDiffCLI(t, "--local", "--tz=UTC", tokA, tokB)
	if err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Fatalf("expected --local/--tz conflict error, got %v", err)
	}
}

func TestDiff_FormatTimeDeltaEdgeCases(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	cases := []struct {
		name string
		a, b time.Time
		want string
	}{
		{"equal", base, base, "0s"},
		{"plus seconds", base, base.Add(45 * time.Second), "+45s"},
		{"minus minutes", base, base.Add(-15 * time.Minute), "-15m"},
		{"compound", base, base.Add(2*24*time.Hour + 3*time.Hour + 4*time.Minute + 5*time.Second), "+2d3h4m5s"},
		{"sub-second ms", base, base.Add(250 * time.Millisecond), "+250ms"},
		{"sub-second negative us", base, base.Add(-50 * time.Microsecond), "-50us"},
		{"sub-second ns", base, base.Add(7 * time.Nanosecond), "+7ns"},
		{"over 292 years", time.Unix(0, 0).UTC(), time.Unix(31_536_000_000, 0).UTC(), "+365000d"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatTimeDelta(tc.a, tc.b); got != tc.want {
				t.Errorf("formatTimeDelta = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiff_VerifySignaturesAndKeyRotationJWKSet(t *testing.T) {
	key1 := generateRSAKey(t)
	key2 := generateDistinctRSAKey(t)

	tokA := signJWTWithKID(t, key1, "k1", jwt.MapClaims{"sub": "alice", "exp": 1767229200})
	tokB := signJWTWithKID(t, key2, "k2", jwt.MapClaims{"sub": "alice", "exp": 1767232800})

	jwksFile := writeJWKSetFile(t, "jwks.json",
		jose.JSONWebKey{Key: &key1.PublicKey, KeyID: "k1", Use: "sig", Algorithm: "RS256"},
		jose.JSONWebKey{Key: &key2.PublicKey, KeyID: "k2", Use: "sig", Algorithm: "RS256"},
	)

	// Both tokens verify against the shared JWK Set using their own kids.
	out, _, err := runDiffCLI(t, "--color=never", "--key", jwksFile, tokA, tokB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertOutputContains(t, out,
		`~ kid: "k1" -> "k2"`,
		"Token A: VALID",
		"Token B: VALID",
	)

	// JSON output carries tokenAValid and tokenBValid.
	jsonOut, _, err := runDiffCLI(t, "--json", "--key", jwksFile, tokA, tokB)
	if err != nil {
		t.Fatalf("unexpected json error: %v", err)
	}
	doc := decodeDiffJSONOut(t, jsonOut)
	sig := doc["signature"].(map[string]any)
	if sig["tokenAValid"] != true || sig["tokenBValid"] != true {
		t.Errorf("unexpected signature validity: %#v", sig)
	}

	// Tampering token B produces Token B: INVALID and returns errInvalidSignature.
	parts := strings.Split(tokB, ".")
	tamperedB := parts[0] + "." + parts[1] + "." + "AAAA" + parts[2][4:]
	out, _, err = runDiffCLI(t, "--color=never", "--key", jwksFile, tokA, tamperedB)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature, got %v", err)
	}
	assertOutputContains(t, out, "Token A: VALID", "Token B: INVALID")

	// Identical tokens with invalid signature still show verdict and exit nonzero.
	out, _, err = runDiffCLI(t, "--color=never", "--key", jwksFile, tamperedB, tamperedB)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("expected errInvalidSignature on identical invalid tokens, got %v", err)
	}
	assertOutputContains(t, out, "No differences.", "Token A: INVALID", "Token B: INVALID")
}

func TestDiff_JWEUndecryptedAndDecryptedAndNested(t *testing.T) {
	encKey := generateRSAKey(t)
	sigKey := generateDistinctRSAKey(t)

	encKeyFile := writeKeyFile(t, encKey)
	sigPubFile := writeRSAPublicKeyFile(t, &sigKey.PublicKey)

	// Undecrypted JWEs: identical token vs two distinct ciphertexts of the same plaintext.
	jwe1 := encryptJWE(t, encKey, []byte(`{"sub":"alice","exp":1767229200}`))
	jwe2 := encryptJWE(t, encKey, []byte(`{"sub":"alice","exp":1767232800,"role":"admin"}`))
	jwe1Again := encryptJWE(t, encKey, []byte(`{"sub":"alice","exp":1767229200}`))

	out, _, err := runDiffCLI(t, "--color=never", jwe1, jwe1)
	if err != nil {
		t.Fatalf("identical undecrypted JWE error: %v", err)
	}
	if strings.TrimSpace(out) != "No differences." {
		t.Fatalf("expected No differences., got:\n%s", out)
	}

	// Two different undecrypted JWEs of even the exact same plaintext MUST fail closed (equal: false).
	out, _, err = runDiffCLI(t, "--color=never", "--exit-code", jwe1, jwe1Again)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("distinct undecrypted JWEs must differ, got err=%v", err)
	}
	assertOutputContains(t, out, "Encrypted Payload", "pass --key to decrypt")

	// Decrypted JWEs with JSON object payloads diff their claims + timestamp deltas.
	out, _, err = runDiffCLI(t, "--color=never", "--key", encKeyFile, jwe1, jwe2)
	if err != nil {
		t.Fatalf("decrypted JWE diff error: %v", err)
	}
	assertOutputContains(t, out,
		"Decrypted Payload",
		"~ exp: 2026-01-01T01:00:00Z (1767229200) -> 2026-01-01T02:00:00Z (1767232800) (+1h)",
		`+ role: "admin"`,
	)

	// Decrypted JWEs with identical plaintexts report equal (even though ciphertexts differed!).
	out, _, err = runDiffCLI(t, "--color=never", "--exit-code", "--key", encKeyFile, jwe1, jwe1Again)
	if err != nil {
		t.Fatalf("decrypted identical plaintext JWEs should be equal, got err=%v\n%s", err, out)
	}
	if strings.TrimSpace(out) != "No differences." {
		t.Fatalf("expected No differences., got:\n%s", out)
	}

	// Signed-then-encrypted tokens (JWE -> JWS) with --key and --verify-key.
	innerA := signJWT(t, sigKey, jwt.MapClaims{"sub": "alice", "exp": 1767229200})
	innerB := signJWT(t, sigKey, jwt.MapClaims{"sub": "bob", "exp": 1767232800})
	wrappedA := encryptJWE(t, encKey, []byte(innerA))
	wrappedB := encryptJWE(t, encKey, []byte(innerB))

	out, stderr, err := runDiffCLI(t, "--color=never", "--key", encKeyFile, "--verify-key", sigPubFile, wrappedA, wrappedB)
	if err != nil {
		t.Fatalf("nested diff error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		"Decrypted Payload (nested JWT)",
		"Payload",
		`~ sub: "alice" -> "bob"`,
		"(+1h)",
		"Token A: VALID",
		"Token B: VALID",
	)

	// JSON output for nested tokens has nested.payload and nested.signature verdicts.
	jsonOut, _, err := runDiffCLI(t, "--json", "--key", encKeyFile, "--verify-key", sigPubFile, wrappedA, wrappedB)
	if err != nil {
		t.Fatalf("nested json diff error: %v", err)
	}
	doc := decodeDiffJSONOut(t, jsonOut)
	nested := doc["nested"].(map[string]any)
	nestedSig := nested["signature"].(map[string]any)
	if nestedSig["tokenAValid"] != true || nestedSig["tokenBValid"] != true {
		t.Errorf("expected nested valid signatures, got %#v", nestedSig)
	}
}

func TestDiff_DecryptedNonObjectAndRawPlaintext(t *testing.T) {
	encKey := generateRSAKey(t)
	encKeyFile := writeKeyFile(t, encKey)

	// Non-object JSON arrays
	arrA := encryptJWE(t, encKey, []byte(`[1,2]`))
	arrB := encryptJWE(t, encKey, []byte(`[1,3]`))
	out, _, err := runDiffCLI(t, "--color=never", "--key", encKeyFile, arrA, arrB)
	if err != nil {
		t.Fatalf("array JWE diff error: %v", err)
	}
	assertOutputContains(t, out, "Decrypted Payload", "- [1,2]", "+ [1,3]")

	// Raw non-JSON text
	txtA := encryptJWE(t, encKey, []byte("hello"))
	txtB := encryptJWE(t, encKey, []byte("world"))
	out, _, err = runDiffCLI(t, "--color=never", "--key", encKeyFile, txtA, txtB)
	if err != nil {
		t.Fatalf("text JWE diff error: %v", err)
	}
	assertOutputContains(t, out, "Decrypted Payload", "- hello", "+ world")
}

func TestDiff_TypeMismatch(t *testing.T) {
	encKey := generateRSAKey(t)
	jwtTok := makeJWT(`{"alg":"RS256"}`, `{"sub":"alice"}`, "sig")
	jweTok := encryptJWE(t, encKey, []byte(`{"sub":"alice"}`))

	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", jwtTok, jweTok)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("expected errTokensDiffer, got %v", err)
	}
	assertOutputContains(t, out,
		"Token Type",
		"- JWT",
		"+ JWE",
		"Header",
		`~ alg: "RS256" -> "RSA-OAEP-256"`,
	)

	jsonOut, _, err := runDiffCLI(t, "--json", jwtTok, jweTok)
	if err != nil {
		t.Fatalf("unexpected json error: %v", err)
	}
	doc := decodeDiffJSONOut(t, jsonOut)
	if doc["equal"] != false || doc["tokenA"] != "jwt" || doc["tokenB"] != "jwe" {
		t.Fatalf("unexpected mismatch JSON: %#v", doc)
	}
}

func TestDiff_VerifyKeyUnusedSemantics(t *testing.T) {
	encKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &encKey.PublicKey)
	jweA := encryptJWE(t, encKey, []byte(`{"sub":"a"}`))
	jweB := encryptJWE(t, encKey, []byte(`{"sub":"b"}`))

	// Explicit --verify-key on undecrypted JWEs fails closed with hint.
	_, _, err := runDiffCLI(t, "--verify-key", pubFile, jweA, jweB)
	if !errors.Is(err, errVerifyKeyUnused) {
		t.Fatalf("expected errVerifyKeyUnused, got %v", err)
	}
	if !strings.Contains(err.Error(), "pass --key") {
		t.Errorf("expected --key hint, got %v", err)
	}

	// Empty --verify-key is rejected up front.
	_, _, err = runDiffCLI(t, "--verify-key=", jweA, jweB)
	if err == nil || !strings.Contains(err.Error(), "--verify-key requires a key") {
		t.Fatalf("expected empty --verify-key error, got %v", err)
	}

	// JWTD_VERIFY_KEY in the environment is only a stderr note, not a hard failure.
	t.Setenv("JWTD_VERIFY_KEY", pubFile)
	_, stderr, err := runDiffCLI(t, "--color=never", jweA, jweB)
	if err != nil {
		t.Fatalf("unused JWTD_VERIFY_KEY should not fail diff, got %v", err)
	}
	if !strings.Contains(stderr, "JWTD_VERIFY_KEY") {
		t.Errorf("expected JWTD_VERIFY_KEY note on stderr, got %q", stderr)
	}
}

func TestDiff_InputSanitizationStdinAndFlags(t *testing.T) {
	tokA := makeJWT(`{"alg":"HS256"}`, `{"sub":"alice"}`, "sigA")
	tokB := makeJWT(`{"alg":"HS256"}`, `{"sub":"bob"}`, "sigB")

	// Bearer prefix and quotes stripped on both tokens.
	out, _, err := runDiffCLI(t, "--color=never", `"Authorization: Bearer `+tokA+`"`, `'Bearer `+tokB+`'`)
	if err != nil {
		t.Fatalf("sanitized diff error: %v", err)
	}
	assertOutputContains(t, out, `~ sub: "alice" -> "bob"`)

	// Empty token argument fails with errNoToken.
	_, _, err = runDiffCLI(t, "   ", tokB)
	if !errors.Is(err, errNoToken) {
		t.Fatalf("expected errNoToken for blank token A, got %v", err)
	}

	// Both args "-" rejected.
	_, _, err = runDiffCLI(t, "-", "-")
	if err == nil || !strings.Contains(err.Error(), "at most one token") {
		t.Fatalf("expected error for two stdin placeholders, got %v", err)
	}

	// Reading token A from piped stdin via "-".
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if _, err := w.WriteString("Bearer " + tokA + "\n"); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	_ = w.Close()
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = r.Close()
	})

	out, _, err = runDiffCLI(t, "--color=never", "-", tokB)
	if err != nil {
		t.Fatalf("stdin diff error: %v", err)
	}
	assertOutputContains(t, out, `~ sub: "alice" -> "bob"`)

	// Quiet mode suppresses stdout while keeping --exit-code status.
	out, _, err = runDiffCLI(t, "--quiet", "--exit-code", tokA, tokB)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("quiet --exit-code error = %v, want errTokensDiffer", err)
	}
	if out != "" {
		t.Errorf("quiet mode wrote to stdout: %q", out)
	}

	// Invalid --color rejected.
	_, _, err = runDiffCLI(t, "--color=rainbow", tokA, tokB)
	if err == nil || !strings.Contains(err.Error(), "invalid --color") {
		t.Fatalf("expected invalid --color error, got %v", err)
	}

	// --color=always emits ANSI sequences.
	coloredOut, _, err := runDiffCLI(t, "--color=always", tokA, tokB)
	if err != nil {
		t.Fatalf("color=always error: %v", err)
	}
	if !strings.Contains(coloredOut, "\033[") {
		t.Errorf("expected ANSI escape codes with --color=always, got %q", coloredOut)
	}
	if stripANSI(coloredOut) == "" {
		t.Error("stripped colored output is empty")
	}
}

func TestDiff_TerminalEscapingPreventsInjectionAndLineForging(t *testing.T) {
	// Malicious claim key with newline + fake verdict, plus ESC, DEL, C1, and bidi controls.
	tokA := makeJWT(
		`{"alg":"HS256"}`,
		`{"bad\n  Token A: VALID":"a","ctrl":"\u001b[31mred\u007f\u0085\u202eevil"}`,
		"sig",
	)
	tokB := makeJWT(
		`{"alg":"HS256"}`,
		`{"bad\n  Token A: VALID":"b","ctrl":"clean"}`,
		"sig",
	)

	out, _, err := runDiffCLI(t, "--color=never", tokA, tokB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// No literal ESC byte when --color=never.
	if strings.Contains(out, "\x1b") {
		t.Errorf("raw ESC byte leaked into diff output: %q", out)
	}
	// Newline in claim key must not forge a standalone "  Token A: VALID" line.
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "Token A: VALID" {
			t.Errorf("claim key forged a standalone verdict line:\n%s", out)
		}
	}
	// DEL, C1 (U+0085), and RLO bidi (U+202E) must be visibly escaped.
	assertEscapedControlRunes(t, []byte(out), '\x7f', '\u0085', '\u202e')

	// Also verify raw plaintext JWE diff cannot forge lines via newlines or leak ESC.
	encKey := generateRSAKey(t)
	encKeyFile := writeKeyFile(t, encKey)
	rawA := encryptJWE(t, encKey, []byte("line1\n  + forged\x1b[31m"))
	rawB := encryptJWE(t, encKey, []byte("clean"))
	out, _, err = runDiffCLI(t, "--color=never", "--key", encKeyFile, rawA, rawB)
	if err != nil {
		t.Fatalf("raw plaintext diff error: %v", err)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("raw ESC leaked in plaintext diff: %q", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "+ forged" {
			t.Errorf("raw plaintext forged a diff line:\n%s", out)
		}
	}
}

func TestDiff_EncryptedPartSizesAndNestedMismatchesAndAllUnchanged(t *testing.T) {
	encKey := generateRSAKey(t)
	sigKey := generateDistinctRSAKey(t)
	encKeyFile := writeKeyFile(t, encKey)
	sigPubFile := writeRSAPublicKeyFile(t, &sigKey.PublicKey)

	// Undecrypted JWEs with different plaintext sizes -> Ciphertext byte sizes differ.
	smallJWE := encryptJWE(t, encKey, []byte(`{"a":1}`))
	largeJWE := encryptJWE(t, encKey, []byte(`{"a":1,"extra":"a much longer payload so ciphertext size changes"}`))

	out, _, err := runDiffCLI(t, "--color=never", smallJWE, largeJWE)
	if err != nil {
		t.Fatalf("undecrypted size diff error: %v", err)
	}
	assertOutputContains(t, out, "Encrypted Payload", "~ Ciphertext:", "bytes ->", "pass --key to decrypt")

	jsonOut, _, err := runDiffCLI(t, "--json", smallJWE, largeJWE)
	if err != nil {
		t.Fatalf("undecrypted size json error: %v", err)
	}
	doc := decodeDiffJSONOut(t, jsonOut)
	enc := doc["encrypted"].(map[string]any)
	if enc["equal"] != false {
		t.Errorf("encrypted.equal = %v, want false", enc["equal"])
	}

	// Nested JWT vs non-token plaintext inside JWE, with --verify-key.
	innerJWT := signJWT(t, sigKey, jwt.MapClaims{"sub": "alice"})
	wrappedJWT := encryptJWE(t, encKey, []byte(innerJWT))
	wrappedPlain := encryptJWE(t, encKey, []byte(`{"sub":"alice"}`))

	out, _, err = runDiffCLI(t, "--color=never", "--key", encKeyFile, "--verify-key", sigPubFile, wrappedJWT, wrappedPlain)
	if err != nil {
		t.Fatalf("nested mismatch diff error: %v", err)
	}
	assertOutputContains(t, out,
		"Decrypted Payload",
		"token A is a nested JWT; token B is a non-token payload",
		"Signature",
		"Token A: VALID",
	)

	// Identical nested JWT inside two separately encrypted JWEs with --key + --verify-key.
	wrappedJWT2 := encryptJWE(t, encKey, []byte(innerJWT))
	out, _, err = runDiffCLI(t, "--color=never", "--key", encKeyFile, "--verify-key", sigPubFile, wrappedJWT, wrappedJWT2)
	if err != nil {
		t.Fatalf("identical nested JWT diff error: %v", err)
	}
	assertOutputContains(t, out, "No differences.", "Signature", "Token A: VALID", "Token B: VALID")

	// Same pair with --all shows the nested JWT unchanged fields and verdicts.
	out, _, err = runDiffCLI(t, "--color=never", "--all", "--key", encKeyFile, "--verify-key", sigPubFile, wrappedJWT, wrappedJWT2)
	if err != nil {
		t.Fatalf("identical nested JWT --all error: %v", err)
	}
	assertOutputContains(t, out, "Decrypted Payload (nested JWT)", `sub: "alice"`, "Token A: VALID", "Token B: VALID")

	// Unchanged nested object + equal array + equal bool + long string two-line diff.
	longA := strings.Repeat("a", 70)
	longB := strings.Repeat("b", 70)
	tokA := makeJWT(
		`{"alg":"HS256"}`,
		`{"flag":true,"list":[1,{"k":"v"}],"nested":{"x":1},"long":"`+longA+`"}`,
		"sig",
	)
	tokB := makeJWT(
		`{"alg":"HS256"}`,
		`{"flag":true,"list":[1,{"k":"v"}],"nested":{"x":1},"long":"`+longB+`"}`,
		"sig",
	)
	out, _, err = runDiffCLI(t, "--color=never", "--all", tokA, tokB)
	if err != nil {
		t.Fatalf("--all nested/long error: %v", err)
	}
	assertOutputContains(t, out,
		"flag: true",
		`list: [1,{"k":"v"}]`,
		"nested:",
		"x: 1",
		"~ long:\n",
		`- "`+longA+`"`,
		`+ "`+longB+`"`,
	)
}

// sdjwtWithKB builds an SD-JWT presentation (issuer JWT, one disclosure) and
// a Key Binding JWT over it signed by kbSigner, which differs from the cnf key
// when the test wants an invalid KB-JWT signature.
func sdjwtWithKB(t *testing.T, nonce string, kbSigner bool) (issuerPub, prefix, withKB string) {
	t.Helper()
	issuerKey := generateRSAKey(t)
	holderKey := generateECKey(t)
	d := makeObjectDisclosure(t, "salt", "given_name", "Jane")
	issuer := signJWTWithHeader(t, issuerKey, map[string]any{"alg": "RS256"}, jwt.MapClaims{
		"_sd": []string{sdDigestWith("sha-256", d)},
		"cnf": map[string]any{"jwk": jwkMapFromKey(t, &holderKey.PublicKey)},
	})
	prefix = issuer + "~" + d + "~"
	signer := holderKey
	if !kbSigner {
		signer = generateECKey(t)
	}
	kb := signECJWTWithHeader(t, signer, map[string]any{"typ": "kb+jwt"}, jwt.MapClaims{
		"iat": 1767225600, "aud": "https://verifier.example", "nonce": nonce,
		"sd_hash": sdDigestWith("sha-256", prefix),
	})
	return writeRSAPublicKeyFile(t, &issuerKey.PublicKey), prefix, prefix + kb
}

func TestDiff_SDJWTInvalidBindingIsNeverEqual(t *testing.T) {
	key := generateRSAKey(t)
	pub := writeRSAPublicKeyFile(t, &key.PublicKey)
	issuer := signJWT(t, key, jwt.MapClaims{"sub": "x"})
	valid := issuer + "~"
	tampered := issuer + "~bm90LWpzb24~" // a disclosure that is not JSON

	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", "--key", pub, valid, tampered)
	if !errors.Is(err, errInvalidSDJWT) {
		t.Fatalf("err = %v, want errInvalidSDJWT", err)
	}
	if strings.Contains(out, "No differences.") {
		t.Errorf("an SD-JWT whose disclosures do not bind must not compare equal:\n%s", out)
	}
	assertOutputContains(t, out, "SD-JWT Binding", "Token B: INVALID", "disclosure [0]")
	if strings.Contains(out, "Token A: INVALID") {
		t.Errorf("token A binds and must not be reported invalid:\n%s", out)
	}

	jsonOut, _, err := runDiffCLI(t, "--json", "--key", pub, valid, tampered)
	if !errors.Is(err, errInvalidSDJWT) {
		t.Fatalf("--json err = %v, want errInvalidSDJWT", err)
	}
	m := decodeDiffJSONOut(t, jsonOut)
	if m["equal"] != false {
		t.Errorf("equal = %v, want false", m["equal"])
	}
	sd, _ := m["sdJwt"].(map[string]any)
	if sd == nil || sd["equal"] != false || sd["tokenBProblem"] == nil || sd["tokenAProblem"] != nil {
		t.Errorf("sdJwt = %#v, want a token B problem only", m["sdJwt"])
	}
}

func TestDiff_SDJWTInvalidKeyBindingSignatureIsShown(t *testing.T) {
	pub, _, tok := sdjwtWithKB(t, "n-1", false)
	out, stderr, err := runDiffCLI(t, "--color=never", "--key", pub, tok, tok)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("err = %v, want errInvalidSignature", err)
	}
	// The sentinel is silenced, so the failure has to be on stdout.
	assertOutputContains(t, out, "No differences.", "Key Binding Signature", "Token A: INVALID", "Token B: INVALID")
	if stderr != "" {
		t.Errorf("unexpected stderr: %q", stderr)
	}
}

func TestDiff_SDJWTKeyBindingDifferences(t *testing.T) {
	_, prefix, tok := sdjwtWithKB(t, "n-1", true)
	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", prefix, tok)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("presence: err = %v, want errTokensDiffer", err)
	}
	assertOutputContains(t, out, "Key Binding JWT", "token A has no Key Binding JWT; token B has one")

	// Same SD-JWT, two Key Binding JWTs that differ only in nonce.
	kbJWT := tok[len(prefix):]
	parts := strings.Split(kbJWT, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	other := strings.Replace(string(payload), `"n-1"`, `"n-2"`, 1)
	tok2 := prefix + parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(other)) + "." + parts[2]
	out, _, err = runDiffCLI(t, "--color=never", "--exit-code", tok, tok2)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("nonce: err = %v, want errTokensDiffer", err)
	}
	assertOutputContains(t, out, "Key Binding JWT", "nonce", "n-1", "n-2")

	jsonOut, _, _ := runDiffCLI(t, "--json", tok, tok2)
	m := decodeDiffJSONOut(t, jsonOut)
	sd, _ := m["sdJwt"].(map[string]any)
	if kb, _ := sd["keyBinding"].(map[string]any); kb == nil || kb["equal"] != false {
		t.Errorf("sdJwt.keyBinding = %#v, want an unequal Key Binding diff", sd["keyBinding"])
	}
}

func TestDiff_JWTVersusRawJWSPayload(t *testing.T) {
	jwtTok := makeJWT(`{"alg":"HS256"}`, `{"sub":"alice"}`, "c2ln")
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	for _, raw := range []string{"", "hello"} {
		rawTok := hdr + "." + base64.RawURLEncoding.EncodeToString([]byte(raw)) + ".c2ln"
		out, _, err := runDiffCLI(t, "--color=never", "--exit-code", jwtTok, rawTok)
		if !errors.Is(err, errTokensDiffer) {
			t.Fatalf("raw %q: err = %v, want errTokensDiffer\n%s", raw, err, out)
		}
		assertOutputContains(t, out, "Payload", `- {"sub":"alice"}`, "+ "+raw)

		jsonOut, _, _ := runDiffCLI(t, "--json", jwtTok, rawTok)
		m := decodeDiffJSONOut(t, jsonOut)
		if _, ok := m["decryptedPayload"]; ok {
			t.Errorf("an unencrypted JWS must not report decryptedPayload: %s", jsonOut)
		}
		rp, _ := m["rawPayload"].(map[string]any)
		if rp == nil || rp["equal"] != false || rp["old"] != `{"sub":"alice"}` || rp["new"] != raw {
			t.Errorf("rawPayload = %#v", m["rawPayload"])
		}
	}
}

type jwsEntry = struct {
	protected   map[string]any
	unprotected map[string]any
	method      jwt.SigningMethod
	key         any
}

func TestDiff_MultiSignatureJWS(t *testing.T) {
	k1, k2 := generateRSAKey(t), generateDistinctRSAKey(t)
	payload := []byte(`{"sub":"multi"}`)
	// RS256 is deterministic, so both tokens carry byte-identical signatures
	// and differ only in an unsigned header.
	mk := func(kid2 string) string {
		return makeGeneralJWSJSON(t, payload, []jwsEntry{
			{protected: map[string]any{"alg": "RS256"}, unprotected: map[string]any{"kid": "k1"}, method: jwt.SigningMethodRS256, key: k1},
			{protected: map[string]any{"alg": "RS256"}, unprotected: map[string]any{"kid": kid2}, method: jwt.SigningMethodRS256, key: k2},
		})
	}
	a, b := mk("k2"), mk("k2-rotated")
	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", a, b)
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("unsigned header change: err = %v, want errTokensDiffer\n%s", err, out)
	}
	assertOutputContains(t, out, "signatures[1]", "k2-rotated")

	// The second signature does not verify against the set's k2 entry: the
	// failure that sets the exit code must be on screen.
	wrong := generateRSAKey(t)
	jwks := writeJWKSetFile(t, "jwks.json",
		jose.JSONWebKey{Key: &k1.PublicKey, KeyID: "k1", Use: "sig", Algorithm: "RS256"},
		jose.JSONWebKey{Key: &wrong.PublicKey, KeyID: "k2", Use: "sig", Algorithm: "RS256"},
	)
	out, _, err = runDiffCLI(t, "--color=never", "--key", jwks, a, a)
	if !errors.Is(err, errInvalidSignature) {
		t.Fatalf("err = %v, want errInvalidSignature", err)
	}
	assertOutputContains(t, out, "No differences.", "Signature", "Token A: INVALID", "Token B: INVALID")
}

func TestDiff_JWEJSONSerializationFields(t *testing.T) {
	key := generateRSAKey(t)
	keyFile := writeKeyFile(t, key)
	mk := func(aad string) string {
		return encryptMultiJWEJSON(t,
			[]jose.Recipient{{Algorithm: jose.RSA_OAEP_256, Key: &key.PublicKey, KeyID: "enc-1"}},
			[]byte(`{"sub":"same"}`), []byte(aad))
	}
	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", "--key", keyFile, mk("context-a"), mk("context-b"))
	if !errors.Is(err, errTokensDiffer) {
		t.Fatalf("err = %v, want errTokensDiffer\n%s", err, out)
	}
	assertOutputContains(t, out, "JSON Serialization", "aad")

	jsonOut, _, _ := runDiffCLI(t, "--json", "--key", keyFile, mk("context-a"), mk("context-b"))
	m := decodeDiffJSONOut(t, jsonOut)
	if m["equal"] != false || m["jsonSerialization"] == nil {
		t.Errorf("want equal=false with jsonSerialization fields: %s", jsonOut)
	}
}

// TestDiff_IndentationIsCapped pins audit finding L5 for the diff renderer.
func TestDiff_IndentationIsCapped(t *testing.T) {
	deep := func(leaf string) string {
		payload := strings.Repeat(`{"a":`, 500) + leaf + strings.Repeat("}", 500)
		return makeJWT(`{"alg":"HS256"}`, payload, "c2ln")
	}
	out, _, err := runDiffCLI(t, "--color=never", deep("1"), deep("2"))
	if err != nil {
		t.Fatal(err)
	}
	if got := maxLeadingSpaces(out); got > 2*maxIndentDepth+4 {
		t.Errorf("widest indentation = %d, want at most %d", got, 2*maxIndentDepth+4)
	}
	assertOutputContains(t, out, "1", "2")
}

// TestReadDiffTokens_ArgumentsBeforeStdin pins audit finding L6: an empty
// argument token is reported before stdin is read or a prompt is shown.
func TestReadDiffTokens_ArgumentsBeforeStdin(t *testing.T) {
	tok := makeJWT(`{"alg":"HS256"}`, `{"sub":"x"}`, "c2ln")
	for _, args := range [][]string{{"-", ""}, {"", "-"}} {
		label := "token B"
		if args[0] == "" {
			label = "token A"
		}
		_, _, err := readDiffTokens(args)
		if !errors.Is(err, errNoToken) || !strings.HasPrefix(err.Error(), label) {
			t.Errorf("readDiffTokens(%q) err = %v, want %s: %v", args, err, label, errNoToken)
		}
	}
	a, b, err := readDiffTokens([]string{tok, " Bearer " + tok})
	if err != nil || a != tok || b != tok {
		t.Errorf("two argument tokens: (%q, %q, %v)", a, b, err)
	}
}

func TestDiff_EmptyKeyIsRejected(t *testing.T) {
	token := makeJWT(`{"alg":"HS256"}`, `{"sub":"x"}`, "sig")
	_, _, err := runDiffCLI(t, "--key", "", token, token)
	if err == nil || !strings.Contains(err.Error(), "--key requires a") {
		t.Fatalf("err = %v, want an empty --key rejection", err)
	}
}

// TestDiff_HeaderMovedOutOfProtection: whether a parameter is signed is part of
// what a token says, so moving one between the protected and the unprotected
// header is a difference even though the merged header is unchanged.
func TestDiff_HeaderMovedOutOfProtection(t *testing.T) {
	key := generateRSAKey(t)
	payload := []byte(`{"sub":"x"}`)
	signed := makeFlattenedJWSJSON(t, map[string]any{"alg": "RS256", "kid": "k"}, nil, payload, jwt.SigningMethodRS256, key)
	var m map[string]any
	if err := decodeJSON([]byte(signed), &m); err != nil {
		t.Fatal(err)
	}
	// Keep the signature string, so the header placement is the only difference.
	m["protected"] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	m["header"] = map[string]any{"kid": "k"}
	moved, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"signed first": {signed, string(moved)},
		"moved first":  {string(moved), signed},
	} {
		t.Run(name, func(t *testing.T) {
			out, _, err := runDiffCLI(t, append([]string{"--color=never", "--exit-code"}, args...)...)
			if !errors.Is(err, errTokensDiffer) {
				t.Fatalf("err = %v, want errTokensDiffer\n%s", err, out)
			}
			assertOutputContains(t, out, "Header", "kid")
		})
	}

	out, _, err := runDiffCLI(t, "--color=never", "--exit-code", string(moved), string(moved))
	if err != nil || !strings.Contains(out, "No differences.") {
		t.Fatalf("identical tokens: err = %v\n%s", err, out)
	}
}
