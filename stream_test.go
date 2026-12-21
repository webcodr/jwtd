package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/chzyer/readline"
	"github.com/golang-jwt/jwt/v5"
)

func runCLIWithStdin(t *testing.T, stdinContent string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	r, w, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatalf("os.Pipe: %v", pipeErr)
	}
	go func() {
		_, _ = io.WriteString(w, stdinContent)
		_ = w.Close()
	}()
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = r.Close()
	})
	return runCLI(t, args...)
}

func TestStream_HumanNDJSONAndMixedFormats(t *testing.T) {
	rsaKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)

	tok1 := signJWT(t, rsaKey, jwt.MapClaims{"sub": "alice", "exp": 1767229200})
	tok2 := signJWT(t, rsaKey, jwt.MapClaims{"sub": "bob", "exp": 1767232800})
	dName := makeObjectDisclosure(t, "s1", "given_name", "Carol")
	sdIssuer := signJWTWithHeader(t, rsaKey,
		map[string]any{"alg": "RS256", "typ": "vc+sd-jwt"},
		jwt.MapClaims{"sub": "carol", "_sd": []string{sdDigestWith("sha-256", dName)}},
	)
	tok3 := sdIssuer + "~" + dName + "~"

	streamInput := "\n  Authorization: Bearer " + tok1 + "\n\n\"" + tok2 + "\"\n" + tok3 + "\n   \n"

	// Human output separates decoded tokens with "---".
	out, stderr, err := runCLIWithStdin(t, streamInput, "--stream", "--color=never", "--key", pubFile)
	if err != nil {
		t.Fatalf("stream human error: %v (stderr: %s)", err, stderr)
	}
	assertOutputContains(t, out,
		`"sub": "alice"`,
		`"sub": "bob"`,
		`"sub": "carol"`,
		`"given_name": "Carol"`,
		"\n---\n",
	)
	if strings.Count(out, "Signature: VALID") != 3 {
		t.Errorf("expected 3 Signature: VALID verdicts, got:\n%s", out)
	}
	if strings.Count(out, "\n---\n") != 2 {
		t.Errorf("expected 2 separators between 3 tokens, got:\n%s", out)
	}

	// --json emits valid NDJSON (one compact JSON object per line).
	jsonOut, _, err := runCLIWithStdin(t, streamInput, "--stream", "--json", "--key", pubFile)
	if err != nil {
		t.Fatalf("stream NDJSON error: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(jsonOut, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 NDJSON lines, got %d:\n%s", len(lines), jsonOut)
	}
	wantSubs := []string{"alice", "bob", "carol"}
	for i, line := range lines {
		var obj map[string]any
		if err := decodeJSON([]byte(line), &obj); err != nil {
			t.Fatalf("NDJSON line %d invalid JSON: %v\nline: %s", i, err, line)
		}
		payload := obj["payload"].(map[string]any)
		if payload["sub"] != wantSubs[i] {
			t.Errorf("line %d sub = %v, want %s", i, payload["sub"], wantSubs[i])
		}
		if obj["signatureValid"] != true {
			t.Errorf("line %d signatureValid = %v, want true", i, obj["signatureValid"])
		}
	}
}

func TestStream_ClaimExtractionWithholdsFailedTokensAndContinues(t *testing.T) {
	rsaKey := generateRSAKey(t)
	otherKey := generateDistinctRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)

	good1 := signJWT(t, rsaKey, jwt.MapClaims{"sub": "alice"})
	badSig := signJWT(t, otherKey, jwt.MapClaims{"sub": "mallory"})
	good2 := signJWT(t, rsaKey, jwt.MapClaims{"sub": "bob"})

	input := good1 + "\n" + badSig + "\n" + good2 + "\n"
	out, stderr, err := runCLIWithStdin(t, input, "--stream", "--key", pubFile, "--claim", "sub")
	if !errors.Is(err, errStreamFailed) {
		t.Fatalf("expected errStreamFailed, got %v", err)
	}
	if out != "alice\nbob\n" {
		t.Errorf("stdout = %q, want %q (bad token must not be printed)", out, "alice\nbob\n")
	}
	if !strings.Contains(stderr, "Signature: INVALID") {
		t.Errorf("expected Signature: INVALID on stderr, got %q", stderr)
	}
}

func TestStream_MalformedLineContinuesAndReportsLineNumber(t *testing.T) {
	tok1 := makeJWT(`{"alg":"HS256"}`, `{"sub":"first"}`, "sig1")
	tok3 := makeJWT(`{"alg":"HS256"}`, `{"sub":"third"}`, "sig3")

	input := tok1 + "\nnot-a-valid-token\n" + tok3 + "\n"
	out, stderr, err := runCLIWithStdin(t, input, "--stream", "--color=never")
	if !errors.Is(err, errStreamFailed) {
		t.Fatalf("expected errStreamFailed, got %v", err)
	}
	assertOutputContains(t, out, `"sub": "first"`, `"sub": "third"`)
	if strings.Count(out, "\n---\n") != 1 {
		t.Errorf("failed middle line must not leave extra separator, got:\n%s", out)
	}
	if !strings.Contains(stderr, "Error (line 2):") {
		t.Errorf("expected line-numbered error on stderr, got %q", stderr)
	}

	// errStreamFailed is silenced by printExecutionError (no duplicate trailing Error:).
	var buf bytes.Buffer
	if err := printExecutionError(&buf, err); err != nil {
		t.Fatalf("printExecutionError: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("printExecutionError should silence errStreamFailed, got %q", buf.String())
	}
}

func TestStream_QuietModeRejectsArgAndEmptyInput(t *testing.T) {
	rsaKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)
	tok := signJWT(t, rsaKey, jwt.MapClaims{"sub": "alice", "exp": 1767229200})

	// Quiet mode passes silently when all tokens pass.
	out, stderr, err := runCLIWithStdin(t, tok+"\n"+tok+"\n", "--stream", "-q", "--key", pubFile, "--at", "1767225600", "--verify-claims")
	if err != nil {
		t.Fatalf("quiet valid stream error: %v (stderr: %s)", err, stderr)
	}
	if out != "" {
		t.Errorf("quiet mode wrote to stdout: %q", out)
	}

	// Quiet mode fails when a token is expired.
	out, _, err = runCLIWithStdin(t, tok+"\n", "--stream", "-q", "--key", pubFile, "--at", "1767230000", "--verify-claims")
	if !errors.Is(err, errStreamFailed) {
		t.Fatalf("expected errStreamFailed for expired token in quiet stream, got %v", err)
	}
	if out != "" {
		t.Errorf("quiet mode wrote to stdout on failure: %q", out)
	}

	// --stream with a positional argument fails up front.
	_, _, err = runCLI(t, "--stream", tok)
	if err == nil || !strings.Contains(err.Error(), "does not accept a token argument") {
		t.Fatalf("expected arg conflict error for --stream, got %v", err)
	}

	// Empty stdin in --stream returns errNoToken.
	_, _, err = runCLIWithStdin(t, "   \n\n", "--stream")
	if !errors.Is(err, errNoToken) {
		t.Fatalf("expected errNoToken for empty stream, got %v", err)
	}
}

func TestReadBoundedLine_LargeAndOverLimit(t *testing.T) {
	// Lines larger than bufio.Scanner's 64 KiB default must work fine.
	big := strings.Repeat("a", 80*1024)
	br := bufio.NewReader(strings.NewReader(big + "\r\nsecond"))

	line1, eof1, err := readBoundedLine(br, maxStdinTokenBytes)
	if err != nil || eof1 || line1 != big {
		t.Fatalf("line1: len=%d eof=%v err=%v", len(line1), eof1, err)
	}
	line2, eof2, err := readBoundedLine(br, maxStdinTokenBytes)
	if err != nil || !eof2 || line2 != "second" {
		t.Fatalf("line2: %q eof=%v err=%v", line2, eof2, err)
	}

	// Exceeding the limit fails immediately with a clear error.
	over := bufio.NewReader(strings.NewReader(strings.Repeat("x", 100) + "\n"))
	_, _, err = readBoundedLine(over, 64)
	if err == nil || !strings.Contains(err.Error(), "exceeds the 64 byte limit") {
		t.Fatalf("expected byte limit error, got %v", err)
	}
}

func TestInteractiveLoop_MultipleTokensErrorsAndExitTriggers(t *testing.T) {
	tok1 := makeJWT(`{"alg":"HS256"}`, `{"sub":"first"}`, "sig1")
	tok2 := makeJWT(`{"alg":"HS256"}`, `{"sub":"second"}`, "sig2")

	// Session: valid token, malformed token (continues), valid token, then "quit".
	inputs := []struct {
		line string
		err  error
	}{
		{line: "Bearer " + tok1},
		{line: "not-a-token"},
		{line: tok2},
		{line: "quit"},
		{line: "should-never-be-read"},
	}
	idx := 0
	next := func() (string, error) {
		in := inputs[idx]
		idx++
		return in.line, in.err
	}

	var out, errBuf bytes.Buffer
	err := runInteractiveLines(next, &out, &errBuf, decodeOptions{jsonOut: true})
	if err != nil {
		t.Fatalf("interactive loop error: %v", err)
	}
	if idx != 4 {
		t.Errorf("loop did not stop on quit: idx=%d, want 4", idx)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON outputs from session, got %d:\n%s", len(lines), out.String())
	}
	var obj1, obj2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &obj1); err != nil {
		t.Fatalf("line 0 invalid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &obj2); err != nil {
		t.Fatalf("line 1 invalid JSON: %v", err)
	}
	if obj1["payload"].(map[string]any)["sub"] != "first" || obj2["payload"].(map[string]any)["sub"] != "second" {
		t.Errorf("unexpected interactive payloads: %v / %v", obj1, obj2)
	}
	if !strings.Contains(errBuf.String(), "Error:") {
		t.Errorf("expected malformed token error on stderr, got %q", errBuf.String())
	}

	// Verify clean exit on empty line, "exit", io.EOF, and readline.ErrInterrupt.
	for _, tc := range []struct {
		name string
		line string
		err  error
	}{
		{"empty line", "   ", nil},
		{"exit", "EXIT", nil},
		{"eof", "", io.EOF},
		{"interrupt", "", readline.ErrInterrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			err := runInteractiveLines(func() (string, error) {
				if called {
					t.Fatal("loop called nextLine after exit condition")
				}
				called = true
				return tc.line, tc.err
			}, &bytes.Buffer{}, &bytes.Buffer{}, decodeOptions{})
			if err != nil {
				t.Errorf("%s returned error: %v", tc.name, err)
			}
		})
	}
}

// TestReadBoundedLine_TrailingCRAtBufferBoundary pins audit finding L1: a line
// of exactly maxBytes whose CR lands at the end of a reader buffer is within
// the limit, as it is anywhere else.
func TestReadBoundedLine_TrailingCRAtBufferBoundary(t *testing.T) {
	const max = 15 // bufio's minimum buffer is 16: 15 bytes plus the CR fill it
	line := strings.Repeat("a", max)
	br := bufio.NewReaderSize(strings.NewReader(line+"\r\n"+"next\n"), 16)
	got, eof, err := readBoundedLine(br, max)
	if err != nil || got != line || eof {
		t.Fatalf("got (%q, %v, %v), want (%q, false, nil)", got, eof, err, line)
	}
	if got, _, err := readBoundedLine(br, max); err != nil || got != "next" {
		t.Fatalf("next line: got (%q, %v)", got, err)
	}

	for name, input := range map[string]string{
		"one byte over":  strings.Repeat("a", max+1) + "\r\n",
		"a flood of CRs": strings.Repeat("\r", 1000) + "\n",
	} {
		br := bufio.NewReaderSize(strings.NewReader(input), 16)
		if _, _, err := readBoundedLine(br, max); err == nil || !strings.Contains(err.Error(), "byte limit") {
			t.Errorf("%s: err = %v, want the byte limit error", name, err)
		}
	}
}

// TestStream_ExtractionVerdictsNameTheirLine pins that a failed extraction,
// whose stdout is withheld, is identified on stderr by its line.
func TestStream_ExtractionVerdictsNameTheirLine(t *testing.T) {
	rsaKey := generateRSAKey(t)
	pubFile := writeRSAPublicKeyFile(t, &rsaKey.PublicKey)
	good := signJWT(t, rsaKey, jwt.MapClaims{"sub": "alice"})
	bad := signJWT(t, generateDistinctRSAKey(t), jwt.MapClaims{"sub": "mallory"})

	_, stderr, err := runCLIWithStdin(t, good+"\n\n"+bad+"\n", "--stream", "--color=never", "--key", pubFile, "--claim", "sub")
	if !errors.Is(err, errStreamFailed) {
		t.Fatalf("err = %v, want errStreamFailed", err)
	}
	if !strings.Contains(stderr, "Line 3:\nSignature: INVALID") {
		t.Errorf("stderr = %q, want the verdict labelled with line 3", stderr)
	}
}

// TestInteractive_FailedTokenPrintsNoSeparator pins that a token which wrote
// nothing to stdout is not followed by a blank separator line.
func TestInteractive_FailedTokenPrintsNoSeparator(t *testing.T) {
	inputs := []string{"not-a-token", makeJWT(`{"alg":"HS256"}`, `{"sub":"x"}`, "c2ln"), ""}
	idx := 0
	next := func() (string, error) { idx++; return inputs[idx-1], nil }
	var out, errBuf bytes.Buffer
	if err := runInteractiveLines(next, &out, &errBuf, decodeOptions{sel: selection{kind: selectPayload}}); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(out.String(), "\n") {
		t.Errorf("a failed token left a blank line: %q", out.String())
	}
}

// TestStream_OverlongLineIsSkipped: one bad line must not leave the tokens
// after it unchecked and unreported.
func TestStream_OverlongLineIsSkipped(t *testing.T) {
	token := makeJWT(`{"alg":"HS256"}`, `{"sub":"x"}`, "c2ln")
	long := strings.Repeat("a", maxStdinTokenBytes+10_000)
	for name, tt := range map[string]struct{ in, out string }{
		"in the middle": {token + "\n" + long + "\n" + token + "\n", "x\nx\n"},
		"just over":     {long[:maxStdinTokenBytes+1] + "\n" + token + "\n", "x\n"},
		"last":          {token + "\n" + long, "x\n"},
		"only":          {long + "\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			err := runStream(strings.NewReader(tt.in), &out, &errOut, decodeOptions{sel: selection{kind: selectClaim, claim: "sub"}})
			if !errors.Is(err, errStreamFailed) {
				t.Fatalf("err = %v, want errStreamFailed", err)
			}
			if out.String() != tt.out {
				t.Errorf("stdout = %q, want %q", out.String(), tt.out)
			}
			if n := strings.Count(errOut.String(), "Error (line"); n != 1 {
				t.Errorf("%d errors reported, want 1:\n%s", n, errOut.String())
			}
		})
	}
}
