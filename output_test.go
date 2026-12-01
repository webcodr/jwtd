package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fatih/color"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestEscapeTerminalText(t *testing.T) {
	allC0 := make([]byte, 0x20)
	var escapedC0 strings.Builder
	for b := byte(0); b < 0x20; b++ {
		allC0[b] = b
		if b == '\t' || b == '\n' {
			escapedC0.WriteByte(b)
		} else {
			fmt.Fprintf(&escapedC0, `\x%02x`, b)
		}
	}

	var allC1 strings.Builder
	var escapedC1 strings.Builder
	for r := rune(0x80); r <= 0x9f; r++ {
		allC1.WriteRune(r)
		fmt.Fprintf(&escapedC1, `\u%04x`, r)
	}

	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{name: "safe UTF-8", input: []byte("plain cafe\u0301 世界"), want: "plain cafe\u0301 世界"},
		{name: "newline and tab", input: []byte("first\n\tsecond"), want: "first\n\tsecond"},
		{name: "carriage return", input: []byte("first\rsecond"), want: `first\x0dsecond`},
		{name: "all C0 controls", input: allC0, want: escapedC0.String()},
		{name: "DEL", input: []byte{'a', 0x7f, 'b'}, want: `a\x7fb`},
		{name: "all C1 controls", input: []byte(allC1.String()), want: escapedC1.String()},
		{name: "invalid UTF-8 bytes", input: []byte{'a', 0xff, 0x80, 0xc2, 'b'}, want: `a\xff\x80\xc2b`},
		{name: "invalid UTF-8 sequence", input: []byte{0xe2, '(', 0xa1}, want: `\xe2(\xa1`},
		{name: "overlong UTF-8", input: []byte{0xc0, 0xaf}, want: `\xc0\xaf`},
		{name: "zero width joiner remains safe", input: []byte("a\u200db"), want: "a\u200db"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := escapeTerminalText(tt.input); got != tt.want {
				t.Errorf("escapeTerminalText(% x) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestTextEscapersEscapeBidiControls(t *testing.T) {
	controls := []rune{
		'\u061c', '\u200e', '\u200f',
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
		'\u2066', '\u2067', '\u2068', '\u2069',
	}
	for _, control := range controls {
		t.Run(fmt.Sprintf("U+%04X", control), func(t *testing.T) {
			input := []byte("a" + string(control) + "b")
			want := fmt.Sprintf(`a\u%04xb`, control)
			if got := escapeTerminalText(input); got != want {
				t.Errorf("escapeTerminalText(%q) = %q, want %q", input, got, want)
			}
			if got := escapeFormattedJSONControls(input); got != want {
				t.Errorf("escapeFormattedJSONControls(%q) = %q, want %q", input, got, want)
			}
		})
	}
}

func TestEscapeFormattedJSONControls(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "trusted ANSI and C1",
			input: "\x1b[32mkey: value\u009b\u009d\u009c\x1b[0m",
			want:  "\x1b[32mkey: value\\u009b\\u009d\\u009c\x1b[0m",
		},
		{
			name:  "colored output with nothing to escape",
			input: "\x1b[34mkey\x1b[0m: \x1b[32m\"value\"\x1b[0m",
			want:  "\x1b[34mkey\x1b[0m: \x1b[32m\"value\"\x1b[0m",
		},
		{name: "DEL", input: "a\x7fb", want: `a\u007fb`},
		{name: "safe Unicode and zero width joiner", input: "cafe\u0301 \u200d 世界", want: "cafe\u0301 \u200d 世界"},
		{name: "already escaped controls", input: `\u007f \u009b \u061c \u202e \u2066`, want: `\u007f \u009b \u061c \u202e \u2066`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := escapeFormattedJSONControls([]byte(tt.input)); got != tt.want {
				t.Errorf("escapeFormattedJSONControls(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// --- formatTimestamps --------------------------------------------------------

func TestFormatTimestamps_AllTimestampFields(t *testing.T) {
	// Pin now to nbf's instant: nbf is already valid (no note) and exp is in the
	// future, so exp carries an "expires in" note while iat/nbf are bare.
	pinTime(t, 1516239022)
	data := map[string]any{
		"iat": float64(1516239022),
		"exp": float64(1716239022),
		"nbf": float64(1516239022),
	}

	formatTimestamps(data)

	expected := fmt.Sprintf("%s (%d)", time.Unix(1516239022, 0).UTC().Format(time.RFC3339), 1516239022)
	if data["iat"] != expected {
		t.Errorf("iat: expected %q, got %v", expected, data["iat"])
	}
	if data["nbf"] != expected {
		t.Errorf("nbf: expected %q, got %v", expected, data["nbf"])
	}

	// 1716239022 - 1516239022 = 200000000s -> 2314 days.
	expectedExp := fmt.Sprintf("%s (%d, expires in 2314d)", time.Unix(1716239022, 0).UTC().Format(time.RFC3339), 1716239022)
	if data["exp"] != expectedExp {
		t.Errorf("exp: expected %q, got %v", expectedExp, data["exp"])
	}
}

func TestFormatTimestamps_AnnotatesExpiredAndNotYetValid(t *testing.T) {
	// now sits between nbf (future) and exp (past): the token is both expired
	// and not yet valid at this instant, exercising both annotations at once.
	pinTime(t, 1000)
	data := map[string]any{
		"iat": float64(500),
		"exp": float64(900),  // before now -> expired
		"nbf": float64(1500), // after now -> not yet valid
	}

	formatTimestamps(data)

	exp, _ := data["exp"].(string)
	// now=1000, exp=900 -> expired 100s ago.
	if !strings.HasSuffix(exp, ", expired 1m ago)") {
		t.Errorf("exp should be annotated expired with elapsed time, got %q", exp)
	}
	nbf, _ := data["nbf"].(string)
	// now=1000, nbf=1500 -> not yet valid, in 500s.
	if !strings.HasSuffix(nbf, ", not yet valid, in 8m)") {
		t.Errorf("nbf should be annotated not yet valid with remaining time, got %q", nbf)
	}
	// iat is never annotated: it has no validity meaning relative to now.
	iat, _ := data["iat"].(string)
	if strings.Contains(iat, "expired") || strings.Contains(iat, "not yet valid") {
		t.Errorf("iat must not be annotated, got %q", iat)
	}
}

func TestFormatTimestamps_InsideValidityWindow(t *testing.T) {
	// now sits inside the validity window: nbf already passed, exp not reached.
	pinTime(t, 1000)
	data := map[string]any{
		"exp": float64(2000),
		"nbf": float64(500),
	}

	formatTimestamps(data)

	// A live token is never "expired" or "not yet valid"...
	for _, key := range []string{"exp", "nbf"} {
		v, _ := data[key].(string)
		if strings.Contains(v, "expired") || strings.Contains(v, "not yet valid") {
			t.Errorf("%s should not be flagged inside the validity window, got %q", key, v)
		}
	}
	// ...but exp still shows the time remaining (1000s -> 16m), while an
	// already-valid nbf carries no note.
	exp, _ := data["exp"].(string)
	if !strings.HasSuffix(exp, ", expires in 16m)") {
		t.Errorf("exp should show time remaining, got %q", exp)
	}
	nbf, _ := data["nbf"].(string)
	expectedNbf := fmt.Sprintf("%s (%d)", time.Unix(500, 0).UTC().Format(time.RFC3339), 500)
	if nbf != expectedNbf {
		t.Errorf("nbf should be bare when already valid: expected %q, got %q", expectedNbf, nbf)
	}
}

func TestFormatTimestamps_NonTimestampFieldsUnchanged(t *testing.T) {
	data := map[string]any{
		"sub":  "1234567890",
		"name": "John Doe",
		"num":  float64(42),
	}

	formatTimestamps(data)

	if data["sub"] != "1234567890" {
		t.Errorf("sub changed: %v", data["sub"])
	}
	if data["name"] != "John Doe" {
		t.Errorf("name changed: %v", data["name"])
	}
	if data["num"] != float64(42) {
		t.Errorf("num changed: %v", data["num"])
	}
}

func TestFormatTimestamps_MixedFields(t *testing.T) {
	// Pin now before exp so it formats with an "expires in" (not expired) note.
	pinTime(t, 1600000000)
	data := map[string]any{
		"sub": "user123",
		"iat": float64(0),
		"exp": float64(1700000000),
	}

	formatTimestamps(data)

	if data["sub"] != "user123" {
		t.Errorf("sub changed: %v", data["sub"])
	}

	expectedIat := fmt.Sprintf("%s (%d)", time.Unix(0, 0).UTC().Format(time.RFC3339), 0)
	if data["iat"] != expectedIat {
		t.Errorf("iat: expected %q, got %v", expectedIat, data["iat"])
	}

	// 1700000000 - 1600000000 = 100000000s -> 1157 days.
	expectedExp := fmt.Sprintf("%s (%d, expires in 1157d)", time.Unix(1700000000, 0).UTC().Format(time.RFC3339), 1700000000)
	if data["exp"] != expectedExp {
		t.Errorf("exp: expected %q, got %v", expectedExp, data["exp"])
	}
}

func TestFormatTimestamps_NonNumericTimestampField(t *testing.T) {
	data := map[string]any{
		"iat": "not-a-number",
	}

	formatTimestamps(data)

	if data["iat"] != "not-a-number" {
		t.Errorf("non-numeric iat was modified: %v", data["iat"])
	}
}

func TestFormatTimestamps_EmptyMap(t *testing.T) {
	data := map[string]any{}
	formatTimestamps(data) // should not panic
	if len(data) != 0 {
		t.Errorf("empty map modified: %v", data)
	}
}

func TestFormatTimestamps_OutputFormat(t *testing.T) {
	data := map[string]any{
		"iat": float64(1516239022),
	}

	formatTimestamps(data)

	val, ok := data["iat"].(string)
	if !ok {
		t.Fatalf("iat should be a string after formatting, got %T", data["iat"])
	}

	if !strings.Contains(val, "2018-01-18T01:30:22Z") {
		t.Errorf("expected RFC3339 date in output, got %s", val)
	}

	if !strings.Contains(val, "1516239022") {
		t.Errorf("expected original epoch in output, got %s", val)
	}

	if val != "2018-01-18T01:30:22Z (1516239022)" {
		t.Errorf("expected '2018-01-18T01:30:22Z (1516239022)', got %s", val)
	}
}

func TestFormatTimestamps_JSONNumber(t *testing.T) {
	tests := []struct {
		name     string
		value    json.Number
		expected any
	}{
		{
			name:     "fractional",
			value:    json.Number("1516239022.75"),
			expected: "2018-01-18T01:30:22.75Z (1516239022.75)",
		},
		{
			name:     "negative fractional",
			value:    json.Number("-0.25"),
			expected: "1969-12-31T23:59:59.75Z (-0.25)",
		},
		{
			name:     "exponent",
			value:    json.Number("1.51623902275e9"),
			expected: "2018-01-18T01:30:22.75Z (1.51623902275e9)",
		},
		{
			name:     "out of RFC3339 range",
			value:    json.Number("253402300800"),
			expected: json.Number("253402300800"),
		},
		{
			name:     "overflows int64 seconds",
			value:    json.Number("1000000000000000000000000000000"),
			expected: json.Number("1000000000000000000000000000000"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := map[string]any{"iat": tt.value}

			formatTimestamps(data)

			if data["iat"] != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, data["iat"])
			}
		})
	}
}

func TestFormatTimestamps_InvalidJSONNumbersUnchanged(t *testing.T) {
	tests := []struct {
		name  string
		value json.Number
	}{
		{name: "fraction", value: json.Number("1/2")},
		{name: "hexadecimal", value: json.Number("0x10")},
		{name: "binary exponent", value: json.Number("1p2")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := map[string]any{"iat": tt.value}

			formatTimestamps(data)

			got, ok := data["iat"].(json.Number)
			if !ok {
				t.Fatalf("expected unchanged json.Number, got %T (%v)", data["iat"], data["iat"])
			}
			if !bytes.Equal([]byte(got), []byte(tt.value)) {
				t.Errorf("expected unchanged text %q, got %q", tt.value, got)
			}
		})
	}
}

func TestFormatTimestamps_FractionalFloat64(t *testing.T) {
	data := map[string]any{"iat": float64(1516239022.75)}

	formatTimestamps(data)

	const expected = "2018-01-18T01:30:22.75Z (1516239022.75)"
	if data["iat"] != expected {
		t.Errorf("expected %q, got %q", expected, data["iat"])
	}
}

func TestHumanizeSeconds(t *testing.T) {
	tests := []struct {
		name    string
		seconds int64
		want    string
	}{
		{"sub-minute seconds", 45, "45s"},
		{"zero", 0, "0s"},
		{"minute boundary rounds down", 119, "1m"},
		{"minutes", 14 * 60, "14m"},
		{"hour boundary rounds down", 119 * 60, "1h"},
		{"hours", 5 * 3600, "5h"},
		{"day boundary rounds down", 47 * 3600, "1d"},
		{"days", 10 * 86400, "10d"},
		{"negative magnitude", -90, "1m"},
		// Beyond what a time.Duration can hold: the old Duration-based
		// arithmetic saturated at ~292 years and rendered every one of these
		// as "106751d".
		{"beyond duration range", 20000000000 - 1700000000, "211805d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := humanizeSeconds(tt.seconds); got != tt.want {
				t.Errorf("humanizeSeconds(%d) = %q, want %q", tt.seconds, got, tt.want)
			}
		})
	}
}

// secondsBetween must truncate toward zero on both sides, including when the
// sub-second parts pull the result across a whole second.
func TestSecondsBetween(t *testing.T) {
	tests := []struct {
		name string
		a, b time.Time
		want int64
	}{
		{"whole seconds", time.Unix(100, 0), time.Unix(40, 0), 60},
		{"negative whole seconds", time.Unix(40, 0), time.Unix(100, 0), -60},
		{"fraction truncates toward zero", time.Unix(1, 0), time.Unix(0, 5e8), 0},
		{"negative fraction truncates toward zero", time.Unix(0, 5e8), time.Unix(1, 0), 0},
		{"fraction adds nothing", time.Unix(2, 5e8), time.Unix(0, 0), 2},
		{"far apart", time.Unix(253402300799, 0), time.Unix(0, 0), 253402300799},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := secondsBetween(tt.a, tt.b); got != tt.want {
				t.Errorf("secondsBetween = %d, want %d", got, tt.want)
			}
		})
	}
}

// Timestamps further out than a time.Duration can represent used to saturate at
// ~292 years, annotating every distant claim with the same bogus "106751d".
func TestTimestampStatus_BeyondDurationRange(t *testing.T) {
	const now = 1700000000
	pinTime(t, now)

	tests := []struct {
		name    string
		claim   string
		seconds int64
		want    string
	}{
		{"future exp", "exp", 20000000000, "expires in 211805d"},
		{"far future exp", "exp", 30000000000, "expires in 327546d"},
		{"furthest representable exp", "exp", 253402300799, "expires in 2913221d"},
		{"future nbf", "nbf", 20000000000, "not yet valid, in 211805d"},
		{"far future nbf", "nbf", 30000000000, "not yet valid, in 327546d"},
		{"furthest representable nbf", "nbf", 253402300799, "not yet valid, in 2913221d"},
		{"past exp", "exp", -20000000000, "expired 251157d ago"},
		{"far past exp", "exp", -30000000000, "expired 366898d ago"},
		{"furthest representable past exp", "exp", -62135596800, "expired 738837d ago"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := timestampStatus(tt.claim, time.Unix(tt.seconds, 0).UTC())
			if got != tt.want {
				t.Errorf("timestampStatus(%q, %d) = %q, want %q", tt.claim, tt.seconds, got, tt.want)
			}
		})
	}
}

// The same values through the display path they actually reach.
func TestFormatTimestamps_BeyondDurationRange(t *testing.T) {
	pinTime(t, 1700000000)

	for _, seconds := range []string{"20000000000", "30000000000", "253402300799"} {
		t.Run(seconds, func(t *testing.T) {
			data := map[string]any{"exp": json.Number(seconds)}
			formatTimestamps(data)

			text, ok := data["exp"].(string)
			if !ok {
				t.Fatalf("exp not rewritten: %v", data["exp"])
			}
			if strings.Contains(text, "106751d") {
				t.Errorf("saturated duration in %q", text)
			}
			if !strings.Contains(text, "expires in ") {
				t.Fatalf("missing annotation in %q", text)
			}
		})
	}
}

func TestFormatTimestamps_ExpiredShowsElapsed(t *testing.T) {
	// now=5000, exp=1400 -> expired 3600s (1h) ago.
	pinTime(t, 5000)
	data := map[string]any{"exp": float64(1400)}

	formatTimestamps(data)

	exp, _ := data["exp"].(string)
	if !strings.HasSuffix(exp, ", expired 1h ago)") {
		t.Errorf("exp should report elapsed time since expiry, got %q", exp)
	}
}

// --- newFormatter ------------------------------------------------------------

func TestNewFormatter_ReturnsFormatter(t *testing.T) {
	f := newFormatter()
	if f == nil {
		t.Fatal("newFormatter returned nil")
	}
	if f.Indent != 2 {
		t.Errorf("expected indent 2, got %d", f.Indent)
	}
}

func TestNewFormatter_MarshalContainsAllValues(t *testing.T) {
	f := newFormatter()
	data := map[string]any{
		"key":  "value",
		"num":  float64(42),
		"flag": true,
		"none": nil,
	}

	out, err := f.Marshal(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(string(out))

	checks := []string{`"key"`, `"value"`, "42", "true", "null"}
	for _, check := range checks {
		if !strings.Contains(plain, check) {
			t.Errorf("output missing %q", check)
		}
	}
}

func TestNewFormatter_IndentsOutput(t *testing.T) {
	f := newFormatter()
	data := map[string]any{
		"key": "value",
	}

	out, err := f.Marshal(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := stripANSI(string(out))
	if !strings.Contains(plain, "  ") {
		t.Error("output not indented")
	}
}

// --- printSection ------------------------------------------------------------

func TestPrintSection_ContainsLabelAndData(t *testing.T) {
	f := newFormatter()
	data := map[string]any{
		"alg": "HS256",
		"typ": "JWT",
	}

	var buf bytes.Buffer
	printSection(&buf, f, "Header", data)

	plain := stripANSI(buf.String())

	if !strings.HasPrefix(plain, "Header\n") {
		t.Errorf("expected output to start with 'Header\\n', got: %q", plain[:min(len(plain), 20)])
	}
	if !strings.Contains(plain, `"alg"`) {
		t.Error("output missing alg field")
	}
	if !strings.Contains(plain, "HS256") {
		t.Error("output missing HS256 value")
	}
	if !strings.Contains(plain, `"typ"`) {
		t.Error("output missing typ field")
	}
}

func TestPrintSection_FormatsJSON(t *testing.T) {
	f := newFormatter()
	data := map[string]any{
		"a": float64(1),
		"b": "two",
	}

	var buf bytes.Buffer
	printSection(&buf, f, "Test", data)

	plain := stripANSI(buf.String())

	// Should be pretty-printed (multi-line with indentation)
	lines := strings.Split(strings.TrimSpace(plain), "\n")
	if len(lines) < 3 {
		t.Errorf("expected multi-line output, got %d lines", len(lines))
	}
}

// --- printSignature ----------------------------------------------------------

func TestPrintSignature_Output(t *testing.T) {
	var buf bytes.Buffer
	printSignature(&buf, "abc123sig")

	plain := stripANSI(buf.String())

	if !strings.Contains(plain, "Signature") {
		t.Error("missing Signature label")
	}
	if !strings.Contains(plain, "abc123sig") {
		t.Error("missing signature value")
	}
}

func TestPrintSignature_LabelsOnSeparateLines(t *testing.T) {
	var buf bytes.Buffer
	printSignature(&buf, "mysig")

	plain := stripANSI(buf.String())
	lines := strings.Split(strings.TrimSpace(plain), "\n")
	if len(lines) != 2 {
		t.Errorf("expected 2 lines, got %d: %v", len(lines), lines)
	}
	if strings.TrimSpace(lines[0]) != "Signature" {
		t.Errorf("first line should be 'Signature', got %q", lines[0])
	}
	if strings.TrimSpace(lines[1]) != "mysig" {
		t.Errorf("second line should be 'mysig', got %q", lines[1])
	}
}

// TestEscapeTerminalText_FastPathMatchesSlowPath pins that the plain-ASCII
// shortcut in escapeTerminalText is a pure optimization: text it accepts must
// come back exactly as the rune-by-rune path would have produced it, and text
// needing any escape must not reach it.
func TestEscapeTerminalText_FastPathMatchesSlowPath(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		wantFast bool
	}{
		{name: "printable ascii", input: []byte("plain ascii payload"), wantFast: true},
		{name: "newlines and tabs", input: []byte("a\tb\nc"), wantFast: true},
		{name: "empty", input: nil, wantFast: true},
		{name: "escape sequence", input: []byte("a\x1b[31mb"), wantFast: false},
		{name: "del", input: []byte("a\x7fb"), wantFast: false},
		{name: "c1 control", input: []byte("a\u009db"), wantFast: false},
		{name: "bidi control", input: []byte("a\u202eb"), wantFast: false},
		{name: "invalid utf-8", input: []byte{'a', 0xff, 'b'}, wantFast: false},
		{name: "valid multibyte", input: []byte("a\u00e4b"), wantFast: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPlainASCIIText(tt.input); got != tt.wantFast {
				t.Errorf("isPlainASCIIText = %v, want %v", got, tt.wantFast)
			}
			if tt.wantFast {
				if got := escapeTerminalText(tt.input); got != string(tt.input) {
					t.Errorf("fast path altered text: got %q, want %q", got, tt.input)
				}
			}
		})
	}
}

// TestEscapeFormattedJSONControls_FastPathMatchesSlowPath pins that the
// below-DEL shortcut is a pure optimization: text it accepts must come back
// unchanged, and text carrying anything escapable must not reach it.
//
// The ANSI cases are the point of the separate predicate. Formatted JSON
// carries the ESC bytes of the formatter's own color codes, so requiring
// printable ASCII (as escapeTerminalText does) would leave the fast path unused
// for every colored render.
func TestEscapeFormattedJSONControls_FastPathMatchesSlowPath(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		wantFast bool
	}{
		{name: "printable ascii", input: []byte(`{"key": "value"}`), wantFast: true},
		{name: "ansi color codes", input: []byte("\x1b[34mkey\x1b[0m"), wantFast: true},
		{name: "newlines and tabs", input: []byte("{\n\t\"key\": 1\n}"), wantFast: true},
		{name: "empty", input: nil, wantFast: true},
		{name: "del", input: []byte("a\x7fb"), wantFast: false},
		{name: "c1 control", input: []byte("a\u009db"), wantFast: false},
		{name: "bidi control", input: []byte("a\u202eb"), wantFast: false},
		{name: "ansi with c1 control", input: []byte("\x1b[34mkey\u009b"), wantFast: false},
		{name: "valid multibyte", input: []byte("a\u00e4b"), wantFast: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBelowDEL(tt.input); got != tt.wantFast {
				t.Errorf("isBelowDEL = %v, want %v", got, tt.wantFast)
			}
			if tt.wantFast {
				if got := escapeFormattedJSONControls(tt.input); got != string(tt.input) {
					t.Errorf("fast path altered text: got %q, want %q", got, tt.input)
				}
			}
		})
	}
}

// TestFormatTimestamps_IntegerAndFractionalAgree pins that the whole-second
// shortcut in claimTime renders the same instant as the exact big.Rat path it
// bypasses.
func TestFormatTimestamps_IntegerAndFractionalAgree(t *testing.T) {
	tests := []struct {
		integer    string
		fractional string
	}{
		{integer: "1516239022", fractional: "1516239022.0"},
		{integer: "0", fractional: "0.0"},
		{integer: "-1", fractional: "-1.0"},
	}

	for _, tt := range tests {
		t.Run(tt.integer, func(t *testing.T) {
			whole, wholeOK := claimTime(tt.integer)
			fraction, fractionOK := claimTime(tt.fractional)
			if !wholeOK || !fractionOK {
				t.Fatalf("expected both forms to convert, got %v and %v", wholeOK, fractionOK)
			}
			if !whole.Equal(fraction) {
				t.Errorf("integer path gave %v, fractional path gave %v", whole, fraction)
			}
		})
	}
}

func TestFormatTimestamps_OIDCClaims(t *testing.T) {
	pinTime(t, 1600000000)
	data := map[string]any{
		"auth_time":  json.Number("1516239022"),
		"updated_at": json.Number("1716239022"),
		"other":      "not-a-timestamp",
	}

	formatTimestamps(data)

	if want := "2018-01-18T01:30:22Z (1516239022)"; data["auth_time"] != want {
		t.Errorf("auth_time = %v, want %q", data["auth_time"], want)
	}
	if want := "2024-05-20T21:03:42Z (1716239022)"; data["updated_at"] != want {
		t.Errorf("updated_at = %v, want %q", data["updated_at"], want)
	}
	// Non-numeric OIDC timestamp claims stay untouched.
	nonNum := map[string]any{"auth_time": "yesterday"}
	formatTimestamps(nonNum)
	if nonNum["auth_time"] != "yesterday" {
		t.Errorf("non-numeric auth_time modified: %v", nonNum["auth_time"])
	}
}

func TestFormatTimestamps_CustomDisplayLocation(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("loading America/New_York: %v", err)
	}
	prev := displayLocation
	displayLocation = ny
	t.Cleanup(func() { displayLocation = prev })

	pinTime(t, 1516239022)
	data := map[string]any{
		"iat": json.Number("1516239022"),
		"exp": json.Number("1516239622"),
		// Year 9999 Dec 31 23:59:59 UTC; NY is -5h (still 9999), whereas a
		// positive offset like +02:00 pushes it into year 10000.
		"updated_at": json.Number("253402300799"),
	}

	formatTimestamps(data)

	if want := "2018-01-17T20:30:22-05:00 (1516239022)"; data["iat"] != want {
		t.Errorf("iat = %v, want %q", data["iat"], want)
	}
	if want := "2018-01-17T20:40:22-05:00 (1516239622, expires in 10m)"; data["exp"] != want {
		t.Errorf("exp = %v, want %q", data["exp"], want)
	}

	// Positive fixed zone pushes 253402300799 into year 10000, so it must fall
	// back to UTC rather than emitting a 5-digit year that breaks RFC3339.
	displayLocation = time.FixedZone("UTC+2", 2*3600)
	boundary := map[string]any{"updated_at": json.Number("253402300799")}
	formatTimestamps(boundary)
	if want := "9999-12-31T23:59:59Z (253402300799)"; boundary["updated_at"] != want {
		t.Errorf("boundary fallback = %v, want %q", boundary["updated_at"], want)
	}
}

func TestDecodeAndPrintJWE_SeparateVerifyKey(t *testing.T) {
	recipient := generateRSAKey(t)
	issuer := generateDistinctRSAKey(t)
	outer := encryptJWE(t, recipient, []byte(signJWT(t, issuer, jwt.MapClaims{"sub": "alice"})))

	l, err := openToken(outer, tokenKeys{decrypt: writeKeyFile(t, recipient), verify: writeRSAPublicKeyFile(t, &issuer.PublicKey)})
	if err != nil {
		t.Fatalf("openToken: %v", err)
	}
	var buf bytes.Buffer
	if err := renderLayerHuman(&buf, newFormatter(), l); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := stripANSI(buf.String())
	for _, want := range []string{"Decrypted Payload (nested JWT)", "alice", "Signature: VALID"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func renderTokenHuman(t *testing.T, token string, keys tokenKeys) (string, error) {
	t.Helper()
	l, err := openToken(token, keys)
	if err != nil {
		t.Fatalf("openToken: %v", err)
	}
	var buf bytes.Buffer
	err = renderLayerHuman(&buf, newFormatter(), l)
	return stripANSI(buf.String()), err
}

func TestRenderCertificates_Human(t *testing.T) {
	pinTime(t, time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC).Unix())
	chain := newTestCertChain(t, "leaf.example")
	token := signJWTWithHeader(t, chain.leafKey, map[string]any{"x5c": chain.x5c()}, jwt.MapClaims{"sub": "u1"})

	out, err := renderTokenHuman(t, token, tokenKeys{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	certs := strings.Index(out, "Certificates")
	payload := strings.Index(out, "Payload")
	if certs < 0 || payload < 0 || certs > payload {
		t.Fatalf("want a Certificates section between Header and Payload:\n%s", out)
	}
	for _, want := range []string{
		"[0] leaf",
		"Subject:  CN=leaf.example,O=jwtd",
		"Issuer:   CN=jwtd Test Root",
		"Valid:    2025-01-01T00:00:00Z to 2026-01-01T00:00:00Z (expired 3d ago)",
		"Key:      RSA 2048",
		"SANs:     DNS:leaf.example, email:ops@leaf.example",
		"SHA-256:",
		"[1] root",
		"Key:      ECDSA P-256",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderCertificates_TimezoneAndNotYetValid(t *testing.T) {
	pinTime(t, time.Date(2024, 12, 31, 23, 55, 0, 0, time.UTC).Unix())
	prev := displayLocation
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatalf("loading location: %v", err)
	}
	displayLocation = loc
	t.Cleanup(func() { displayLocation = prev })

	chain := newTestCertChain(t, "leaf.example")
	token := signJWTWithHeader(t, chain.leafKey, map[string]any{"x5c": chain.x5c()}, jwt.MapClaims{"sub": "u1"})
	out, err := renderTokenHuman(t, token, tokenKeys{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "2025-01-01T01:00:00+01:00 to 2026-01-01T01:00:00+01:00 (not yet valid, in 5m)") {
		t.Errorf("want the validity window in the display timezone with a not-yet-valid note:\n%s", out)
	}
}

func TestRenderCertificates_EscapesSubject(t *testing.T) {
	chain := newTestCertChain(t, "evil\x1b[31m\u202e.example")
	token := signJWTWithHeader(t, chain.leafKey, map[string]any{"x5c": chain.x5c()}, jwt.MapClaims{"sub": "u1"})
	l, err := openToken(token, tokenKeys{})
	if err != nil {
		t.Fatalf("openToken: %v", err)
	}
	var buf bytes.Buffer
	if err := renderLayerHuman(&buf, newFormatter(), l); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	section := buf.String()[strings.Index(buf.String(), "Certificates"):]
	section = section[:strings.Index(section, "Payload")]
	if strings.ContainsRune(stripANSI(section), 0x1b) || strings.ContainsRune(section, 0x202e) {
		t.Errorf("certificate subject reached the terminal raw: %q", section)
	}
}

func TestRenderCertificates_MalformedX5CDoesNotFail(t *testing.T) {
	token := signJWTWithHeader(t, generateRSAKey(t), map[string]any{"x5c": "nope"}, jwt.MapClaims{"sub": "u1"})
	out, err := renderTokenHuman(t, token, tokenKeys{})
	if err != nil {
		t.Fatalf("a malformed x5c must not fail the decode: %v", err)
	}
	if !strings.Contains(out, "x5c is not an array") {
		t.Errorf("want a note about the malformed x5c:\n%s", out)
	}
}

func TestRenderCertificates_ThumbprintLines(t *testing.T) {
	chain := newTestCertChain(t, "leaf.example")
	sum := sha256.Sum256(chain.leafDER)
	token := signJWTWithHeader(t, chain.leafKey, map[string]any{
		"x5c":      chain.x5c(),
		"x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:]),
		"x5t":      "AAAA",
	}, jwt.MapClaims{"sub": "u1"})
	out, err := renderTokenHuman(t, token, tokenKeys{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"x5t#S256: matches the leaf certificate", "x5t: does not match the leaf certificate"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderCertificates_NestedJWE(t *testing.T) {
	chain := newTestCertChain(t, "leaf.example")
	inner := signJWTWithHeader(t, chain.leafKey, map[string]any{"x5c": chain.x5c()}, jwt.MapClaims{"sub": "u1"})
	recipient := generateRSAKey(t)
	outer := encryptJWE(t, recipient, []byte(inner))

	out, err := renderTokenHuman(t, outer, tokenKeys{decrypt: writeKeyFile(t, recipient)})
	if err != nil && !errors.Is(err, errInvalidSignature) {
		t.Fatalf("unexpected error: %v", err)
	}
	nested := strings.Index(out, "Decrypted Payload (nested JWT)")
	if nested < 0 || !strings.Contains(out[nested:], "[0] leaf") {
		t.Errorf("want the nested token's certificates inside the nested section:\n%s", out)
	}
}

// certificatesSection returns the stripped Certificates section of a render.
func certificatesSection(t *testing.T, out string) string {
	t.Helper()
	start := strings.Index(out, "Certificates")
	end := strings.Index(out, "Payload")
	if start < 0 || end < start {
		t.Fatalf("no Certificates section before Payload:\n%s", out)
	}
	return out[start:end]
}

func TestRenderCertificates_NewlineCannotForgeLines(t *testing.T) {
	der, key := selfSignedCertDER(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "evil\n  x5t#S256: matches the leaf certificate"},
		DNSNames:  []string{"a.example\n    SHA-256:  fake"},
		NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	token := signJWTWithHeader(t, key, map[string]any{"x5c": []any{base64.StdEncoding.EncodeToString(der)}}, jwt.MapClaims{"sub": "u1"})
	out, err := renderTokenHuman(t, token, tokenKeys{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	section := certificatesSection(t, out)
	var thumbprints int
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, "    SHA-256:") {
			thumbprints++
		}
		if strings.HasPrefix(line, "  x5t#S256:") {
			t.Errorf("certificate text forged a thumbprint-match line:\n%s", section)
		}
	}
	if thumbprints != 1 {
		t.Errorf("found %d SHA-256 lines for one certificate, want 1:\n%s", thumbprints, section)
	}
}

func TestRenderCertificates_FarFutureNotAfterInEastTimezone(t *testing.T) {
	prev := displayLocation
	loc, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Fatalf("loading location: %v", err)
	}
	displayLocation = loc
	t.Cleanup(func() { displayLocation = prev })

	der, key := selfSignedCertDER(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "forever"},
		NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	})
	token := signJWTWithHeader(t, key, map[string]any{"x5c": []any{base64.StdEncoding.EncodeToString(der)}}, jwt.MapClaims{"sub": "u1"})
	out, err := renderTokenHuman(t, token, tokenKeys{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	section := certificatesSection(t, out)
	if strings.Contains(section, "10000-") || !strings.Contains(section, "9999-12-31T23:59:59Z") {
		t.Errorf("want a year-9999 notAfter to fall back to UTC rather than overflow:\n%s", section)
	}
}

func TestRenderCertificates_EdgeCases(t *testing.T) {
	chain := newTestCertChain(t, "leaf.example")
	key := generateRSAKey(t)
	tests := []struct {
		name    string
		header  map[string]any
		want    []string
		notWant []string
	}{
		{"empty x5c", map[string]any{"x5c": []any{}}, []string{"x5c is empty"}, nil},
		{"undecodable middle entry has no role", map[string]any{"x5c": []any{chain.x5c()[0], "AAAA", chain.x5c()[1]}}, []string{"  [1]\n"}, []string{"[1] intermediate"}},
		{"thumbprint against an undecodable leaf", map[string]any{"x5c": []any{"AAAA"}, "x5t#S256": "abc"}, []string{"x5t#S256: could not be checked"}, nil},
		{"non-string thumbprint", map[string]any{"x5c": chain.x5c(), "x5t": 42}, []string{"x5t: could not be checked"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := renderTokenHuman(t, signJWTWithHeader(t, key, tt.header, jwt.MapClaims{"sub": "u1"}), tokenKeys{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			section := certificatesSection(t, out)
			for _, w := range tt.want {
				if !strings.Contains(section, w) {
					t.Errorf("section missing %q:\n%s", w, section)
				}
			}
			for _, nw := range tt.notWant {
				if strings.Contains(section, nw) {
					t.Errorf("section must not contain %q:\n%s", nw, section)
				}
			}
		})
	}
}

func TestRenderCertificates_MatchIsNotStyledAsAVerdict(t *testing.T) {
	disableColorPrev := color.NoColor
	color.NoColor = false
	t.Cleanup(func() { color.NoColor = disableColorPrev })

	chain := newTestCertChain(t, "leaf.example")
	sum := sha256.Sum256(chain.leafDER)
	token := signJWTWithHeader(t, chain.leafKey, map[string]any{"x5c": chain.x5c(), "x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:])}, jwt.MapClaims{"sub": "u1"})
	l, err := openToken(token, tokenKeys{})
	if err != nil {
		t.Fatalf("openToken: %v", err)
	}
	var buf bytes.Buffer
	if err := renderLayerHuman(&buf, newFormatter(), l); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	green := validStyle.printfWrap().prefix
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, "matches the leaf certificate") && strings.Contains(line, green) {
			t.Errorf("a thumbprint match the token asserts about itself must not look like a VALID verdict: %q", line)
		}
	}
}

// TestPrintVerdict_EscapesReason pins audit finding L3: printVerdict escapes
// the reason itself, so no caller can let token-supplied text forge a verdict
// line, and escaping an already-escaped reason changes nothing.
func TestPrintVerdict_EscapesReason(t *testing.T) {
	prev := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = prev })

	raw := "bad\nSignature: VALID\r\x1b[2K‮"
	var a, b bytes.Buffer
	if err := printVerdict(&a, "Claims", false, raw); err != nil {
		t.Fatal(err)
	}
	if err := printVerdict(&b, "Claims", false, escapeCertText(raw)); err != nil {
		t.Fatal(err)
	}
	if strings.Count(a.String(), "\n") != 2 || strings.ContainsAny(a.String(), "\r\x1b‮") {
		t.Errorf("reason was not escaped: %q", a.String())
	}
	if a.String() != b.String() {
		t.Errorf("escaping is not idempotent:\n%q\n%q", a.String(), b.String())
	}
}
