package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/chzyer/readline"
)

// errStreamFailed is returned when one or more lines in --stream mode failed
// after their per-line errors or verdicts were already written to stderr/stdout.
// printExecutionError silences it so main exits nonzero without printing a
// redundant trailing "Error:" line.
var errStreamFailed = errors.New("one or more tokens in stream failed")

type decodeOptions struct {
	keys           tokenKeys
	verifyFromFlag bool
	checks         claimChecks
	expectedAlg    string
	sel            selection
	jsonOut        bool
	compactJSON    bool
}

// processToken decodes, verifies, and renders one token according to opts.
// Used by both single-token run() and --stream / looping interactive mode so
// every key, algorithm, claim, extraction, and output rule lives in one place.
func processToken(w, errw io.Writer, token string, opts decodeOptions) error {
	if isJSONSerialization(token) {
		jws, jwe, jweHeader, jweMeta, err := parseJSONSerialization(token)
		if err != nil {
			return err
		}
		if jws != nil {
			if err := checkExpectedAlgForJWSJSON(jws, opts.expectedAlg); err != nil {
				return err
			}
			l, err := openJSONJWS(jws, opts.keys, false)
			if err != nil {
				return err
			}
			return renderOpenedLayer(w, errw, l, opts)
		}
		if err := checkExpectedAlgForJWEJSON(jweHeader, jweMeta, opts.expectedAlg); err != nil {
			return err
		}
		l, err := openJSONJWE(token, jwe, jweHeader, jweMeta, opts.keys, false)
		if err != nil {
			return err
		}
		if err := checkVerifyKeyUsed(errw, l, opts.keys, opts.verifyFromFlag); err != nil {
			return err
		}
		printVerificationNotes(errw, l, opts.keys)
		return renderOpenedLayer(w, errw, l, opts)
	}

	if isSDJWT(token) {
		sd, err := parseSDJWT(token)
		if err != nil {
			return err
		}
		if err := checkExpectedAlg(sd.issuer.method.Alg(), opts.expectedAlg); err != nil {
			return err
		}
		l, err := openSDJWT(sd, opts.keys, false)
		if err != nil {
			return err
		}
		return renderOpenedLayer(w, errw, l, opts)
	}

	if isJWE(token) {
		jwe, header, err := parseJWE(token)
		if err != nil {
			return err
		}
		alg, _ := header["alg"].(string)
		if err := checkExpectedAlg(alg, opts.expectedAlg); err != nil {
			return err
		}
		l, err := openJWE(token, jwe, header, opts.keys, false)
		if err != nil {
			return err
		}
		if err := checkVerifyKeyUsed(errw, l, opts.keys, opts.verifyFromFlag); err != nil {
			return err
		}
		printVerificationNotes(errw, l, opts.keys)
		return renderOpenedLayer(w, errw, l, opts)
	}

	p, err := parseUnverifiedJWT(token)
	if err != nil {
		if rawP, ok := parseRawCompactJWS(token); ok {
			p = rawP
		} else {
			return err
		}
	}
	if err := checkExpectedAlg(p.method.Alg(), opts.expectedAlg); err != nil {
		return err
	}
	l, err := openJWT(p, opts.keys, false)
	if err != nil {
		return err
	}
	return renderOpenedLayer(w, errw, l, opts)
}

func renderOpenedLayer(w, errw io.Writer, l *tokenLayer, opts decodeOptions) error {
	if opts.sel.active() {
		return extractLayer(w, errw, l, opts.checks, opts.sel, opts.jsonOut)
	}
	if opts.jsonOut {
		if opts.compactJSON {
			return decodeLayerNDJSON(w, l, opts.checks)
		}
		return decodeLayerJSON(w, l, opts.checks)
	}
	return decodeLayerHuman(w, l, opts.checks)
}

// runStream decodes newline-delimited tokens from in. Blank lines are skipped.
// Each line is bounded by maxStdinTokenBytes so an unbounded stream cannot
// exhaust memory. In human mode, decoded tokens are separated by a dimmed "---"
// divider; under --json, one compact JSON object is emitted per line (NDJSON).
// Processing continues past individual token failures, over-long lines
// included, and returns errStreamFailed at EOF if any token failed, or
// errNoToken if no tokens were supplied.
func runStream(in io.Reader, out, errw io.Writer, opts decodeOptions) error {
	opts.compactJSON = opts.jsonOut
	br := bufio.NewReader(in)

	lineNum := 0
	processed := 0
	emitted := 0
	failed := 0

	for {
		rawLine, eof, err := readBoundedLine(br, maxStdinTokenBytes)
		if err != nil {
			lineNum++
			_, _ = fmt.Fprintf(errw, "Error (line %d): %v\n", lineNum, err)
			var tooLong *lineTooLongError
			if !errors.As(err, &tooLong) {
				return errStreamFailed
			}
			// Only this line is lost: the tokens after it are still checked.
			processed++
			failed++
			rest := skipLine(br, tooLong.sliceErr)
			if rest == nil {
				continue
			}
			if !errors.Is(rest, io.EOF) {
				_, _ = fmt.Fprintf(errw, "Error (line %d): reading stdin: %v\n", lineNum, rest)
			}
			return errStreamFailed
		}
		if eof && rawLine == "" {
			break
		}
		lineNum++

		token := sanitizeToken(rawLine)
		if token == "" {
			if eof {
				break
			}
			continue
		}

		processed++
		var buf, ebuf bytes.Buffer
		perr := processToken(&buf, &ebuf, token, opts)
		// Verdicts and notes a token writes to stderr are labelled with its
		// line: when extraction withholds a failed token's stdout, they are
		// all that is left of it, and nothing else says which line failed.
		if ebuf.Len() > 0 {
			if _, err := fmt.Fprintf(errw, "Line %d:\n", lineNum); err != nil {
				return err
			}
			if _, err := errw.Write(ebuf.Bytes()); err != nil {
				return err
			}
		}
		if buf.Len() > 0 {
			if emitted > 0 && !opts.jsonOut && opts.sel.kind != selectClaim {
				if _, err := fmt.Fprintln(out); err != nil {
					return err
				}
				if err := dimStyle.fprintln(out, "---"); err != nil {
					return err
				}
				if _, err := fmt.Fprintln(out); err != nil {
					return err
				}
			}
			if _, err := out.Write(buf.Bytes()); err != nil {
				return err
			}
			emitted++
		}
		if perr != nil {
			failed++
			if !isSilentVerdictError(perr) {
				_, _ = fmt.Fprintf(errw, "Error (line %d): %v\n", lineNum, perr)
			}
		}

		if eof {
			break
		}
	}

	if processed == 0 {
		return errNoToken
	}
	if failed > 0 {
		return errStreamFailed
	}
	return nil
}

func isSilentVerdictError(err error) bool {
	return errors.Is(err, errInvalidSignature) ||
		errors.Is(err, errInvalidClaims) ||
		errors.Is(err, errInvalidSDJWT) ||
		errors.Is(err, errTokensDiffer) ||
		errors.Is(err, errStreamFailed)
}

// lineTooLongError reports a line over the limit. sliceErr is the state of the
// read that crossed it, which tells skipLine whether the line had ended.
type lineTooLongError struct {
	limit    int
	sliceErr error
}

func (e *lineTooLongError) Error() string {
	return fmt.Sprintf("reading stdin: line exceeds the %d byte limit", e.limit)
}

// skipLine discards the rest of a line without buffering it, continuing from
// the outcome of the last ReadSlice. It returns nil at the end of the line.
func skipLine(r *bufio.Reader, sliceErr error) error {
	for errors.Is(sliceErr, bufio.ErrBufferFull) {
		_, sliceErr = r.ReadSlice('\n')
	}
	return sliceErr
}

// readBoundedLine reads one '\n'-delimited line up to maxBytes (excluding the
// trailing CR/LF), failing immediately if a line exceeds maxBytes rather than
// buffering unbounded input.
func readBoundedLine(r *bufio.Reader, maxBytes int) (line string, eof bool, err error) {
	var buf bytes.Buffer
	for {
		chunk, sliceErr := r.ReadSlice('\n')
		buf.Write(chunk)
		// A trailing CR/LF is not part of the line, so it does not count
		// against the limit — wherever the reader's buffer boundary fell. The
		// raw cap keeps a run of CRs from buffering without bound.
		if buf.Len() > maxBytes+2 || len(bytes.TrimRight(buf.Bytes(), "\r\n")) > maxBytes {
			return "", false, &lineTooLongError{limit: maxBytes, sliceErr: sliceErr}
		}
		switch {
		case sliceErr == nil:
			return strings.TrimRight(buf.String(), "\r\n"), false, nil
		case errors.Is(sliceErr, bufio.ErrBufferFull):
			continue
		case errors.Is(sliceErr, io.EOF):
			return strings.TrimRight(buf.String(), "\r\n"), true, nil
		default:
			return "", false, fmt.Errorf("reading stdin: %w", sliceErr)
		}
	}
}

// runInteractiveLoop runs a looping readline session on an interactive TTY,
// decoding tokens until an empty line, "exit"/"quit", EOF (Ctrl+D), or Ctrl+C.
func runInteractiveLoop(out, errw io.Writer, opts decodeOptions) (err error) {
	rl, err := newPrompt("Enter JWT/JWE (empty line or Ctrl+D to quit): ")
	if err != nil {
		return fmt.Errorf("initializing readline: %w", err)
	}
	defer func() {
		if cerr := rl.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("closing readline: %w", cerr)
		}
	}()

	return runInteractiveLines(rl.Readline, out, errw, opts)
}

// runInteractiveLines drives the interactive decoding loop using nextLine so
// the session behavior is unit-testable without a PTY.
func runInteractiveLines(nextLine func() (string, error), out, errw io.Writer, opts decodeOptions) error {
	opts.compactJSON = opts.jsonOut
	for {
		line, err := nextLine()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, readline.ErrInterrupt) {
				return nil
			}
			return fmt.Errorf("reading input: %w", err)
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.EqualFold(trimmed, "exit") || strings.EqualFold(trimmed, "quit") {
			return nil
		}

		token := sanitizeToken(trimmed)
		if token == "" {
			_ = printExecutionError(errw, errNoToken)
			continue
		}

		var buf bytes.Buffer
		if perr := processToken(&buf, errw, token, opts); perr != nil {
			_ = printExecutionError(errw, perr)
		}
		_, _ = out.Write(buf.Bytes())
		// The blank line separates decoded tokens; a token that wrote nothing
		// (a withheld extraction, a parse error) gets none.
		if buf.Len() > 0 && !opts.jsonOut && opts.sel.kind != selectClaim {
			_, _ = fmt.Fprintln(out)
		}
	}
}
