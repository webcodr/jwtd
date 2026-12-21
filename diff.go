package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fatih/color"
)

// errTokensDiffer is returned when `jwtd diff --exit-code` finds differences
// between the two tokens. Like errInvalidSignature and errInvalidClaims, it
// drives the exit status without printing an extra "Error:" line to stderr.
var errTokensDiffer = errors.New("tokens differ")

var (
	diffAddStyle    = newStyle(color.FgGreen)
	diffRemoveStyle = newStyle(color.FgRed)
	diffChangeStyle = newStyle(color.FgYellow)
)

type diffStatus string

const (
	diffUnchanged diffStatus = "unchanged"
	diffAdded     diffStatus = "added"
	diffRemoved   diffStatus = "removed"
	diffChanged   diffStatus = "changed"
)

// fieldDiff is one key's semantic comparison inside a JSON object.
type fieldDiff struct {
	key          string
	status       diffStatus
	oldVal       any
	newVal       any
	children     []fieldDiff
	isTimestamp  bool
	oldTime      *time.Time
	newTime      *time.Time
	deltaSeconds *int64
	deltaText    string
}

type signatureDiff struct {
	equal    bool
	sigA     string
	sigB     string
	verdictA *verdict
	verdictB *verdict
}

type encryptedDiff struct {
	equal   bool
	bothRaw bool
	partsA  *jweEncrypted
	partsB  *jweEncrypted
	note    string
}

type plaintextDiff struct {
	equal      bool
	bothObject bool
	fields     []fieldDiff
	bothJSON   bool
	oldVal     any
	newVal     any
	oldRaw     []byte
	newRaw     []byte
	note       string
}

// layerDiff is the structured diff between two opened token layers. Both the
// human and --json renderers consume this struct so the two modes cannot
// disagree on equality or field changes.
type layerDiff struct {
	equal        bool
	tokenAType   string
	tokenBType   string
	typeMismatch bool

	headerLabel string
	header      []fieldDiff
	headerEqual bool

	payload      []fieldDiff
	payloadEqual bool
	signature    *signatureDiff

	// rawPayload compares JWS payloads that are not both claims sets.
	rawPayload *plaintextDiff
	// sd compares SD-JWT bindings and Key Binding JWTs.
	sd *sdjwtDiff

	// jsonSer compares JWE JSON Serialization fields outside the protected
	// header; nil unless either token uses the JSON Serialization.
	jsonSer      []fieldDiff
	jsonSerEqual bool

	encrypted        *encryptedDiff
	decryptedPayload *plaintextDiff
	nested           *layerDiff
	nestedLabel      string
}

func tokenLayerType(l *tokenLayer) string {
	if l.sdjwt != nil {
		return "sd-jwt"
	}
	if l.jws != nil || l.jsonJWS != nil {
		return "jwt"
	}
	return "jwe"
}

func tokenLayerHeader(l *tokenLayer) map[string]any {
	if l.sdjwt != nil {
		return l.sdjwt.issuer.header
	}
	if l.jws != nil {
		return l.jws.header
	}
	if l.jsonJWS != nil {
		if len(l.jsonJWS.signatures) > 0 {
			return l.jsonJWS.signatures[0].header
		}
		return map[string]any{}
	}
	if l.jweJSON != nil && len(l.header) == 0 {
		return jweRecipientHeader(l.header, l.jweJSON, 0)
	}
	return l.header
}

func jweEncryptedFromToken(token string) *jweEncrypted {
	parts, ok := jweEncryptedParts(token)
	if !ok {
		return nil
	}
	return &jweEncrypted{
		EncryptedKeyBytes: intPtr(base64URLLen(parts[1])),
		IVBytes:           base64URLLen(parts[2]),
		CiphertextBytes:   base64URLLen(parts[3]),
		AuthTagBytes:      base64URLLen(parts[4]),
	}
}

// diffLayers compares two opened tokens recursively.
func diffLayers(a, b *tokenLayer) *layerDiff {
	typeA := tokenLayerType(a)
	typeB := tokenLayerType(b)

	if typeA != typeB {
		header, headerEqual := diffMaps(tokenLayerHeader(a), tokenLayerHeader(b), false)
		d := &layerDiff{
			equal:        false,
			tokenAType:   typeA,
			tokenBType:   typeB,
			typeMismatch: true,
			headerLabel:  "Header",
			header:       header,
			headerEqual:  headerEqual,
		}
		if va, vb := a.tokenVerdict(), b.tokenVerdict(); va != nil || vb != nil {
			d.signature = &signatureDiff{
				equal:    false,
				sigA:     layerSigString(a),
				sigB:     layerSigString(b),
				verdictA: va,
				verdictB: vb,
			}
		}
		return d
	}

	if a.sdjwt != nil {
		header, headerEqual := diffMaps(a.sdjwt.issuer.header, b.sdjwt.issuer.header, false)
		claimsA := a.sdjwt.reconstructed
		if claimsA == nil {
			claimsA = a.sdjwt.issuer.claims
		}
		claimsB := b.sdjwt.reconstructed
		if claimsB == nil {
			claimsB = b.sdjwt.issuer.claims
		}
		payload, payloadEqual := diffMaps(map[string]any(claimsA), map[string]any(claimsB), true)
		sigEqual := a.sdjwt.issuer.parts[2] == b.sdjwt.issuer.parts[2]
		sd := diffSDJWT(a.sdjwt, b.sdjwt)
		return &layerDiff{
			equal:        headerEqual && payloadEqual && sigEqual && sd.equal,
			tokenAType:   "sd-jwt",
			tokenBType:   "sd-jwt",
			headerLabel:  "Header",
			header:       header,
			headerEqual:  headerEqual,
			payload:      payload,
			payloadEqual: payloadEqual,
			signature: &signatureDiff{
				equal:    sigEqual,
				sigA:     a.sdjwt.issuer.parts[2],
				sigB:     b.sdjwt.issuer.parts[2],
				verdictA: a.sig,
				verdictB: b.sig,
			},
			sd: sd,
		}
	}

	if a.jws != nil || a.jsonJWS != nil {
		hdrA, hdrB := jwsDiffHeaders(a, b)
		header, headerEqual := diffMaps(hdrA, hdrB, false)

		sigA, sigB := layerSigString(a), layerSigString(b)
		sigEqual := sigA == sigB
		d := &layerDiff{
			tokenAType:  "jwt",
			tokenBType:  "jwt",
			headerLabel: "Header",
			header:      header,
			headerEqual: headerEqual,
			signature: &signatureDiff{
				equal:    sigEqual,
				sigA:     sigA,
				sigB:     sigB,
				verdictA: a.layerVerdict(),
				verdictB: b.layerVerdict(),
			},
		}

		claimsA, claimsB := layerClaims(a), layerClaims(b)
		if claimsA != nil && claimsB != nil {
			d.payload, d.payloadEqual = diffMaps(claimsA, claimsB, true)
			d.equal = headerEqual && d.payloadEqual && sigEqual
			return d
		}
		// At least one payload is not a claims set, so the two are compared as
		// payloads: a claims set on one side is its payload bytes, never a
		// missing value that an empty payload on the other side would equal.
		d.rawPayload = diffPlaintext(layerPayloadBytes(a), layerPayloadBytes(b))
		d.payloadEqual = d.rawPayload.equal
		d.equal = headerEqual && d.payloadEqual && sigEqual
		return d
	}

	// Both layers are JWE.
	header, headerEqual := diffMaps(a.header, b.header, false)
	d := &layerDiff{
		tokenAType:  "jwe",
		tokenBType:  "jwe",
		headerLabel: "Protected Header",
		header:      header,
		headerEqual: headerEqual,
	}
	// The JSON Serialization carries headers and AAD outside the protected
	// header. The AAD is authenticated and the unprotected headers select keys,
	// so a difference in either is a difference in the token.
	if a.jweJSON != nil || b.jweJSON != nil {
		d.jsonSer, d.jsonSerEqual = diffMaps(jweSerializationFields(a), jweSerializationFields(b), false)
		headerEqual = headerEqual && d.jsonSerEqual
	}

	if !a.decrypted && !b.decrypted {
		rawEqual := a.jweToken == b.jweToken
		d.encrypted = &encryptedDiff{
			equal:   rawEqual,
			bothRaw: true,
			partsA:  layerEncryptedParts(a),
			partsB:  layerEncryptedParts(b),
			note:    "encrypted; pass --key to decrypt and compare payloads",
		}
		d.equal = headerEqual && rawEqual
		return d
	}

	if a.decrypted != b.decrypted {
		note := "token A is decrypted; token B could not be decrypted"
		if !a.decrypted {
			note = "token A could not be decrypted; token B is decrypted"
		}
		d.encrypted = &encryptedDiff{
			equal:  false,
			partsA: layerEncryptedParts(a),
			partsB: layerEncryptedParts(b),
			note:   note,
		}
		if va, vb := a.tokenVerdict(), b.tokenVerdict(); va != nil || vb != nil {
			d.signature = &signatureDiff{equal: false, verdictA: va, verdictB: vb}
		}
		d.equal = false
		return d
	}

	// Both JWEs are decrypted.
	if a.nested != nil && b.nested != nil {
		d.nested = diffLayers(a.nested, b.nested)
		switch ta, tb := tokenLayerType(a.nested), tokenLayerType(b.nested); {
		case ta != tb:
			d.nestedLabel = "Decrypted Payload (nested token)"
		case ta == "sd-jwt":
			d.nestedLabel = "Decrypted Payload (nested SD-JWT)"
		case ta == "jwt":
			d.nestedLabel = "Decrypted Payload (nested JWT)"
		default:
			d.nestedLabel = "Decrypted Payload (nested JWE)"
		}
		d.equal = headerEqual && d.nested.equal
		return d
	}

	if a.nested != nil || b.nested != nil {
		var note string
		if a.nested != nil {
			note = fmt.Sprintf("token A is a nested %s; token B is a non-token payload", strings.ToUpper(tokenLayerType(a.nested)))
		} else {
			note = fmt.Sprintf("token A is a non-token payload; token B is a nested %s", strings.ToUpper(tokenLayerType(b.nested)))
		}
		d.decryptedPayload = &plaintextDiff{
			equal: false,
			note:  note,
		}
		if va, vb := a.tokenVerdict(), b.tokenVerdict(); va != nil || vb != nil {
			d.signature = &signatureDiff{equal: false, verdictA: va, verdictB: vb}
		}
		d.equal = false
		return d
	}

	// Neither decrypted to a nested token; compare plaintexts.
	d.decryptedPayload = diffPlaintext(a.plaintext, b.plaintext)
	d.equal = headerEqual && d.decryptedPayload.equal
	return d
}

// diffPlaintext compares two payloads that are not both claims sets: as JSON
// objects field by field, as other JSON values, or as raw bytes.
func diffPlaintext(a, b []byte) *plaintextDiff {
	var valA, valB any
	errA := decodeJSON(a, &valA)
	errB := decodeJSON(b, &valB)
	if errA == nil && errB == nil {
		mapA, okA := valA.(map[string]any)
		mapB, okB := valB.(map[string]any)
		if okA && okB && mapA != nil && mapB != nil {
			fields, equal := diffMaps(mapA, mapB, true)
			return &plaintextDiff{equal: equal, bothObject: true, bothJSON: true, fields: fields}
		}
		return &plaintextDiff{equal: jsonEqual(valA, valB), bothJSON: true, oldVal: valA, newVal: valB}
	}
	return &plaintextDiff{equal: bytes.Equal(a, b), oldRaw: a, newRaw: b}
}

// sdjwtDiff compares what an SD-JWT carries besides its issuer-signed JWT:
// whether its disclosures and Key Binding JWT bind, and the Key Binding JWT.
type sdjwtDiff struct {
	equal bool
	// problemA and problemB are each token's binding failure, "" when it binds.
	problemA string
	problemB string
	// kb is set when both tokens carry a Key Binding JWT; kbNote when only one
	// does.
	kb       *layerDiff
	kbA, kbB *tokenLayer
	kbNote   string
}

// diffSDJWT compares SD-JWT bindings and Key Binding JWTs. A token whose
// binding failed is never equal to anything: its reconstructed claims fall
// back to the issuer payload, so comparing claims alone would report a
// tampered presentation identical to the one it was tampered from.
func diffSDJWT(a, b *parsedSDJWT) *sdjwtDiff {
	sd := &sdjwtDiff{problemA: a.bindingFailure(), problemB: b.bindingFailure()}
	switch {
	case a.kb != nil && b.kb != nil:
		sd.kbA = &tokenLayer{jws: a.kb.jws, sig: a.kb.sig}
		sd.kbB = &tokenLayer{jws: b.kb.jws, sig: b.kb.sig}
		sd.kb = diffLayers(sd.kbA, sd.kbB)
	case a.kb != nil:
		sd.kbNote = "token A has a Key Binding JWT; token B has none"
	case b.kb != nil:
		sd.kbNote = "token A has no Key Binding JWT; token B has one"
	}
	sd.equal = sd.problemA == "" && sd.problemB == "" && sd.kbNote == "" && (sd.kb == nil || sd.kb.equal)
	return sd
}

// jwsDiffHeaders returns the headers two JWS layers are compared by. A JWS
// JSON Serialization with several signatures has a header per signature, so
// every entry is compared rather than only the first. The signed and unsigned
// parts are kept apart there and whenever either token has an unprotected
// header: the merged header would hide a parameter that moved out of the
// signature's protection.
func jwsDiffHeaders(a, b *tokenLayer) (map[string]any, map[string]any) {
	split := func(l *tokenLayer) bool {
		return l.jsonJWS != nil && (len(l.jsonJWS.signatures) > 1 || len(l.jsonJWS.signatures[0].unprotected) > 0)
	}
	if !split(a) && !split(b) {
		return tokenLayerHeader(a), tokenLayerHeader(b)
	}
	return perSignatureHeaders(a), perSignatureHeaders(b)
}

func perSignatureHeaders(l *tokenLayer) map[string]any {
	out := map[string]any{}
	if l.jws != nil {
		out["signatures[0]"] = map[string]any{"protected": l.jws.header}
		return out
	}
	for i, s := range l.jsonJWS.signatures {
		entry := map[string]any{}
		if s.protected != nil {
			entry["protected"] = s.protected
		}
		if s.unprotected != nil {
			entry["header"] = s.unprotected
		}
		out[fmt.Sprintf("signatures[%d]", i)] = entry
	}
	return out
}

// jweSerializationFields returns the parts of a JWE JSON Serialization outside
// the protected header: the serialization form, the shared unprotected header,
// the AAD, and each recipient's header and encrypted key size. The encrypted
// keys themselves are left out because they differ on every encryption, as
// they do for compact JWEs.
func jweSerializationFields(l *tokenLayer) map[string]any {
	if l.jweJSON == nil {
		return map[string]any{"serialization": "compact"}
	}
	meta := l.jweJSON
	m := map[string]any{"serialization": meta.serialization}
	if meta.unprotected != nil {
		m["unprotected"] = meta.unprotected
	}
	if meta.aad != "" {
		m["aad"] = meta.aad
	}
	recipients := map[string]any{}
	for i, r := range meta.recipients {
		// The encrypted key's size, not its bytes: those differ on every
		// encryption, while its size follows from the recipient's key.
		entry := map[string]any{"encryptedKeyBytes": json.Number(strconv.Itoa(base64URLLen(r.encryptedKey)))}
		if r.header != nil {
			entry["header"] = r.header
		}
		recipients[fmt.Sprintf("[%d]", i)] = entry
	}
	m["recipients"] = recipients
	return m
}

func layerEncryptedParts(l *tokenLayer) *jweEncrypted {
	if l.jweJSON != nil {
		return jsonJWEParts(l.jweJSON)
	}
	return jweEncryptedFromToken(l.jweToken)
}

// diffMaps compares two JSON objects recursively. When timestamps is true,
// top-level JWT/OIDC timestamp claims (iat, exp, nbf, auth_time, updated_at)
// are parsed so renderers can format dates and human-readable deltas.
func diffMaps(a, b map[string]any, timestamps bool) ([]fieldDiff, bool) {
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, exists := a[k]; !exists {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	diffs := make([]fieldDiff, 0, len(keys))
	allEqual := true

	for _, k := range keys {
		va, inA := a[k]
		vb, inB := b[k]
		isTS := timestamps && isTimestampClaim(k)

		switch {
		case inA && !inB:
			allEqual = false
			fd := fieldDiff{key: k, status: diffRemoved, oldVal: va, isTimestamp: isTS}
			if isTS {
				fd.oldTime = parseTimestampValue(va)
			}
			diffs = append(diffs, fd)

		case !inA && inB:
			allEqual = false
			fd := fieldDiff{key: k, status: diffAdded, newVal: vb, isTimestamp: isTS}
			if isTS {
				fd.newTime = parseTimestampValue(vb)
			}
			diffs = append(diffs, fd)

		default:
			mapA, okA := va.(map[string]any)
			mapB, okB := vb.(map[string]any)
			if okA && okB && mapA != nil && mapB != nil {
				children, eq := diffMaps(mapA, mapB, false)
				if eq {
					diffs = append(diffs, fieldDiff{
						key:      k,
						status:   diffUnchanged,
						oldVal:   va,
						newVal:   vb,
						children: children,
					})
				} else {
					allEqual = false
					diffs = append(diffs, fieldDiff{
						key:      k,
						status:   diffChanged,
						children: children,
					})
				}
				continue
			}

			if jsonEqual(va, vb) {
				fd := fieldDiff{key: k, status: diffUnchanged, oldVal: va, newVal: vb, isTimestamp: isTS}
				if isTS {
					fd.oldTime = parseTimestampValue(va)
					fd.newTime = fd.oldTime
				}
				diffs = append(diffs, fd)
				continue
			}

			allEqual = false
			fd := fieldDiff{key: k, status: diffChanged, oldVal: va, newVal: vb, isTimestamp: isTS}
			if isTS {
				fd.oldTime = parseTimestampValue(va)
				fd.newTime = parseTimestampValue(vb)
				if fd.oldTime != nil && fd.newTime != nil {
					secs := secondsBetween(*fd.newTime, *fd.oldTime)
					fd.deltaSeconds = &secs
					fd.deltaText = formatTimeDelta(*fd.oldTime, *fd.newTime)
				}
			}
			diffs = append(diffs, fd)
		}
	}

	return diffs, allEqual
}

// jsonEqual compares two decoded JSON values with exact json.Number semantics.
func jsonEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch va := a.(type) {
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb
	case string:
		vb, ok := b.(string)
		return ok && va == vb
	case json.Number:
		vb, ok := b.(json.Number)
		return ok && va.String() == vb.String()
	case float64:
		vb, ok := b.(float64)
		return ok && va == vb
	case []any:
		vb, ok := b.([]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if !jsonEqual(va[i], vb[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		vb, ok := b.(map[string]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for k, elemA := range va {
			elemB, exists := vb[k]
			if !exists || !jsonEqual(elemA, elemB) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func parseTimestampValue(v any) *time.Time {
	var text string
	switch num := v.(type) {
	case json.Number:
		text = num.String()
	case float64:
		text = strconv.FormatFloat(num, 'f', -1, 64)
	default:
		return nil
	}
	t, ok := claimTime(text)
	if !ok {
		return nil
	}
	return &t
}

// formatTimeDelta renders the signed delta from oldT to newT (e.g. "+1h",
// "-15m", "+1h30m", "+500ms", "0s"). It operates on Unix seconds rather than
// time.Duration so deltas beyond ±292 years never saturate.
func formatTimeDelta(oldT, newT time.Time) string {
	if oldT.Equal(newT) {
		return "0s"
	}
	sign := "+"
	earlier, later := oldT, newT
	if newT.Before(oldT) {
		sign = "-"
		earlier, later = newT, oldT
	}
	secs := later.Unix() - earlier.Unix()
	nanos := int64(later.Nanosecond()) - int64(earlier.Nanosecond())
	if nanos < 0 {
		secs--
		nanos += 1_000_000_000
	}
	if secs == 0 {
		switch {
		case nanos >= 1_000_000:
			return fmt.Sprintf("%s%dms", sign, nanos/1_000_000)
		case nanos >= 1_000:
			return fmt.Sprintf("%s%dus", sign, nanos/1_000)
		default:
			return fmt.Sprintf("%s%dns", sign, nanos)
		}
	}
	const (
		minute = 60
		hour   = 60 * minute
		day    = 24 * hour
	)
	var b strings.Builder
	b.WriteString(sign)
	if d := secs / day; d > 0 {
		fmt.Fprintf(&b, "%dd", d)
		secs %= day
	}
	if h := secs / hour; h > 0 {
		fmt.Fprintf(&b, "%dh", h)
		secs %= hour
	}
	if m := secs / minute; m > 0 {
		fmt.Fprintf(&b, "%dm", m)
		secs %= minute
	}
	if secs > 0 {
		fmt.Fprintf(&b, "%ds", secs)
	}
	return b.String()
}

// --- Human Renderer ----------------------------------------------------------

type diffRenderOpts struct {
	showAll  bool
	exitCode bool
}

// renderDiffHuman prints the structured human-readable diff for two opened
// tokens and returns errInvalidSignature (if any signature check failed) or
// errTokensDiffer (if --exit-code is set and the tokens differ).
func renderDiffHuman(w io.Writer, a, b *tokenLayer, d *layerDiff, opts diffRenderOpts) error {
	if d.equal && !opts.showAll {
		if _, err := fmt.Fprintln(w, "No differences."); err != nil {
			return err
		}
		if err := renderVerdictSummary(w, a, b); err != nil {
			return err
		}
		return diffOutcomeError(a, b, d, opts.exitCode)
	}

	first := true
	if err := renderLayerDiffHuman(w, a, b, d, opts.showAll, &first); err != nil {
		return err
	}
	return diffOutcomeError(a, b, d, opts.exitCode)
}

// diffOutcomeError returns the exit-code sentinel. Every failure it reports is
// also rendered by the diff itself, because the sentinels are silenced.
func diffOutcomeError(a, b *tokenLayer, d *layerDiff, exitCode bool) error {
	if f := a.signatureFailure(); f != nil {
		return fmt.Errorf("%w: token A: %s", errInvalidSignature, f.reason)
	}
	if f := b.signatureFailure(); f != nil {
		return fmt.Errorf("%w: token B: %s", errInvalidSignature, f.reason)
	}
	if reason := a.sdjwtBindingFailure(); reason != "" {
		return fmt.Errorf("%w: token A: %s", errInvalidSDJWT, reason)
	}
	if reason := b.sdjwtBindingFailure(); reason != "" {
		return fmt.Errorf("%w: token B: %s", errInvalidSDJWT, reason)
	}
	if exitCode && !d.equal {
		return errTokensDiffer
	}
	return nil
}

// renderVerdictSummary prints signature verdicts when two tokens are identical
// and --all is off, so verification results are still visible.
func renderVerdictSummary(w io.Writer, a, b *tokenLayer) error {
	for la, lb := a, b; la != nil && lb != nil; la, lb = la.nested, lb.nested {
		if err := renderVerdictSection(w, "Signature", la.layerVerdict(), lb.layerVerdict()); err != nil {
			return err
		}
		if la.sdjwt != nil && lb.sdjwt != nil && la.sdjwt.kb != nil && lb.sdjwt.kb != nil {
			if err := renderVerdictSection(w, "Key Binding Signature", la.sdjwt.kb.sig, lb.sdjwt.kb.sig); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderVerdictSection(w io.Writer, label string, va, vb *verdict) error {
	if va == nil && vb == nil {
		return nil
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if err := labelStyle.fprintln(w, label); err != nil {
		return err
	}
	return renderTokenVerdicts(w, va, vb)
}

func sectionBreak(w io.Writer, first *bool) error {
	if *first {
		*first = false
		return nil
	}
	_, err := fmt.Fprintln(w)
	return err
}

func renderLayerDiffHuman(w io.Writer, a, b *tokenLayer, d *layerDiff, showAll bool, first *bool) error {
	if d.typeMismatch {
		if err := sectionBreak(w, first); err != nil {
			return err
		}
		if err := labelStyle.fprintln(w, "Token Type"); err != nil {
			return err
		}
		if err := diffRemoveStyle.fprintln(w, "  - "+strings.ToUpper(d.tokenAType)); err != nil {
			return err
		}
		if err := diffAddStyle.fprintln(w, "  + "+strings.ToUpper(d.tokenBType)); err != nil {
			return err
		}
	}

	if hasVisibleFields(d.header, showAll) {
		if err := sectionBreak(w, first); err != nil {
			return err
		}
		if err := labelStyle.fprintln(w, d.headerLabel); err != nil {
			return err
		}
		if err := renderFieldDiffs(w, d.header, 1, showAll); err != nil {
			return err
		}
	}

	if d.typeMismatch {
		if err := renderSideVerdicts(w, a, b, first); err != nil {
			return err
		}
		return nil
	}

	if d.tokenAType == "jwt" || d.tokenAType == "sd-jwt" {
		if hasVisibleFields(d.payload, showAll) {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, "Payload"); err != nil {
				return err
			}
			if err := renderFieldDiffs(w, d.payload, 1, showAll); err != nil {
				return err
			}
		} else if d.rawPayload != nil && (!d.rawPayload.equal || showAll) {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, "Payload"); err != nil {
				return err
			}
			if err := renderPlaintextDiff(w, d.rawPayload, showAll); err != nil {
				return err
			}
		}

		sig := d.signature
		showSig := sig != nil && (!sig.equal || showAll || sig.verdictA != nil || sig.verdictB != nil)
		if showSig {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, "Signature"); err != nil {
				return err
			}
			if !sig.equal {
				if err := diffRemoveStyle.fprintln(w, "  - "+escapeCertText(sig.sigA)); err != nil {
					return err
				}
				if err := diffAddStyle.fprintln(w, "  + "+escapeCertText(sig.sigB)); err != nil {
					return err
				}
			} else if showAll {
				if err := dimStyle.fprintln(w, "    "+escapeCertText(sig.sigA)); err != nil {
					return err
				}
			}
			if sig.verdictA != nil || sig.verdictB != nil {
				if err := renderTokenVerdicts(w, sig.verdictA, sig.verdictB); err != nil {
					return err
				}
			}
		}
		if d.sd != nil {
			return renderSDJWTDiffHuman(w, d.sd, showAll, first)
		}
		return nil
	}

	// Both layers are JWE.
	if d.jsonSer != nil && hasVisibleFields(d.jsonSer, showAll) {
		if err := sectionBreak(w, first); err != nil {
			return err
		}
		if err := labelStyle.fprintln(w, "JSON Serialization"); err != nil {
			return err
		}
		if err := renderFieldDiffs(w, d.jsonSer, 1, showAll); err != nil {
			return err
		}
	}

	if d.encrypted != nil {
		if !d.encrypted.equal || showAll {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, "Encrypted Payload"); err != nil {
				return err
			}
			if err := renderEncryptedDiff(w, d.encrypted, showAll); err != nil {
				return err
			}
		}
		if err := renderSideVerdicts(w, a, b, first); err != nil {
			return err
		}
		return nil
	}

	if d.nested != nil {
		if !d.nested.equal || showAll || a.nested.hasVerdict() || b.nested.hasVerdict() {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, d.nestedLabel); err != nil {
				return err
			}
			var nestedBuf bytes.Buffer
			nestedFirst := true
			if err := renderLayerDiffHuman(&nestedBuf, a.nested, b.nested, d.nested, showAll, &nestedFirst); err != nil {
				return err
			}
			if nestedBuf.Len() > 0 {
				if _, err := fmt.Fprintln(w); err != nil {
					return err
				}
				if _, err := w.Write(nestedBuf.Bytes()); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if d.decryptedPayload != nil {
		if !d.decryptedPayload.equal || showAll {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, "Decrypted Payload"); err != nil {
				return err
			}
			if err := renderPlaintextDiff(w, d.decryptedPayload, showAll); err != nil {
				return err
			}
		}
		if err := renderSideVerdicts(w, a, b, first); err != nil {
			return err
		}
	}
	return nil
}

// renderSDJWTDiffHuman renders SD-JWT binding failures and the Key Binding JWT
// comparison. A binding failure is printed whenever there is one: it decides
// the exit code, and its sentinel is silenced.
func renderSDJWTDiffHuman(w io.Writer, sd *sdjwtDiff, showAll bool, first *bool) error {
	if sd.problemA != "" || sd.problemB != "" {
		if err := sectionBreak(w, first); err != nil {
			return err
		}
		if err := labelStyle.fprintln(w, "SD-JWT Binding"); err != nil {
			return err
		}
		for _, entry := range []struct{ label, problem string }{{"Token A", sd.problemA}, {"Token B", sd.problemB}} {
			if entry.problem == "" {
				continue
			}
			if err := invalidStyle.fprintln(w, "  "+entry.label+": INVALID"); err != nil {
				return err
			}
			if err := dimStyle.fprintf(w, "    %s\n", escapeCertText(entry.problem)); err != nil {
				return err
			}
		}
	}

	if sd.kbNote != "" {
		if err := sectionBreak(w, first); err != nil {
			return err
		}
		if err := labelStyle.fprintln(w, "Key Binding JWT"); err != nil {
			return err
		}
		return dimStyle.fprintf(w, "  %s\n", sd.kbNote)
	}
	if sd.kb == nil || (sd.kb.equal && !showAll && sd.kbA.sig == nil && sd.kbB.sig == nil) {
		return nil
	}
	var kbBuf bytes.Buffer
	kbFirst := true
	if err := renderLayerDiffHuman(&kbBuf, sd.kbA, sd.kbB, sd.kb, showAll, &kbFirst); err != nil {
		return err
	}
	if kbBuf.Len() == 0 {
		return nil
	}
	if err := sectionBreak(w, first); err != nil {
		return err
	}
	if err := labelStyle.fprintln(w, "Key Binding JWT"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	_, err := w.Write(kbBuf.Bytes())
	return err
}

func (l *tokenLayer) hasVerdict() bool {
	for ; l != nil; l = l.nested {
		if l.layerVerdict() != nil {
			return true
		}
		if l.sdjwt != nil && l.sdjwt.kb != nil && l.sdjwt.kb.sig != nil {
			return true
		}
	}
	return false
}

func layerSigString(l *tokenLayer) string {
	if l.sdjwt != nil {
		return l.sdjwt.issuer.parts[2]
	}
	if l.jws != nil {
		return l.jws.parts[2]
	}
	if l.jsonJWS != nil && len(l.jsonJWS.signatures) > 0 {
		sigs := make([]string, len(l.jsonJWS.signatures))
		for i, s := range l.jsonJWS.signatures {
			sigs[i] = s.sigB64
		}
		return strings.Join(sigs, ",")
	}
	return ""
}

// layerClaims returns a JWS layer's claims set, or nil when its payload is not
// one.
func layerClaims(l *tokenLayer) map[string]any {
	if l.jws != nil && l.jws.claims != nil {
		return map[string]any(l.jws.claims)
	}
	if l.jsonJWS != nil && l.jsonJWS.claims != nil {
		return map[string]any(l.jsonJWS.claims)
	}
	return nil
}

// layerPayloadBytes returns a JWS layer's decoded payload, claims set or not.
func layerPayloadBytes(l *tokenLayer) []byte {
	if l.jws != nil {
		if l.jws.claims == nil {
			return l.jws.rawPayload
		}
		// The segment already decoded once while parsing.
		b, _ := base64.RawURLEncoding.DecodeString(l.jws.parts[1])
		return b
	}
	if l.jsonJWS != nil {
		return l.jsonJWS.rawPayload
	}
	return nil
}

// innermostVerdict returns the verdict of the deepest layer that has one.
func (l *tokenLayer) innermostVerdict() *verdict {
	var found *verdict
	for ; l != nil; l = l.nested {
		if v := l.layerVerdict(); v != nil {
			found = v
		}
	}
	return found
}

// tokenVerdict is the one verdict shown for a whole token where its layers are
// not compared side by side: its outermost failure, wherever in the chain it
// is (a Key Binding JWT included), else its innermost verdict. A failure that
// sets the exit code is therefore always the one on screen.
func (l *tokenLayer) tokenVerdict() *verdict {
	if f := l.signatureFailure(); f != nil {
		return f
	}
	return l.innermostVerdict()
}

// renderSideVerdicts prints signature verdicts when the two tokens have
// mismatched shapes (e.g. JWT vs JWE, or nested JWT vs plaintext JWE) so any
// verification check that ran is still shown.
func renderSideVerdicts(w io.Writer, a, b *tokenLayer, first *bool) error {
	va, vb := a.tokenVerdict(), b.tokenVerdict()
	if va == nil && vb == nil {
		return nil
	}
	if err := sectionBreak(w, first); err != nil {
		return err
	}
	if err := labelStyle.fprintln(w, "Signature"); err != nil {
		return err
	}
	return renderTokenVerdicts(w, va, vb)
}

func renderTokenVerdicts(w io.Writer, va, vb *verdict) error {
	for _, entry := range []struct {
		label string
		v     *verdict
	}{{"Token A", va}, {"Token B", vb}} {
		if entry.v == nil {
			continue
		}
		if entry.v.valid {
			if err := validStyle.fprintln(w, "  "+entry.label+": VALID"); err != nil {
				return err
			}
		} else {
			if err := invalidStyle.fprintln(w, "  "+entry.label+": INVALID"); err != nil {
				return err
			}
			if err := dimStyle.fprintf(w, "    %s\n", escapeCertText(entry.v.reason)); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderEncryptedDiff(w io.Writer, enc *encryptedDiff, showAll bool) error {
	if enc.bothRaw && enc.partsA != nil && enc.partsB != nil {
		type row struct {
			name string
			a, b int
		}
		var rows []row
		// A multi-recipient JWE has no single encrypted key; its recipients'
		// keys are compared under JSON Serialization instead of being shown
		// here as a size of 0.
		if ka, kb := enc.partsA.EncryptedKeyBytes, enc.partsB.EncryptedKeyBytes; ka != nil && kb != nil {
			rows = append(rows, row{"Encrypted Key", *ka, *kb})
		}
		rows = append(rows,
			row{"IV", enc.partsA.IVBytes, enc.partsB.IVBytes},
			row{"Ciphertext", enc.partsA.CiphertextBytes, enc.partsB.CiphertextBytes},
			row{"Auth Tag", enc.partsA.AuthTagBytes, enc.partsB.AuthTagBytes},
		)
		anyPrinted := false
		for _, r := range rows {
			if r.a == r.b && !showAll {
				continue
			}
			anyPrinted = true
			sa, sb := formatByteSize(r.a), formatByteSize(r.b)
			if r.a == r.b {
				if err := dimStyle.fprintf(w, "    %s: %s\n", r.name, sa); err != nil {
					return err
				}
			} else {
				ch := diffChangeStyle.wrap()
				kc := keyStyle.wrap()
				rc := diffRemoveStyle.wrap()
				dc := dimStyle.wrap()
				ac := diffAddStyle.wrap()
				if _, err := fmt.Fprintf(w, "  %s~%s %s%s%s: %s%s%s %s->%s %s%s%s\n",
					ch.prefix, ch.suffix,
					kc.prefix, r.name, kc.suffix,
					rc.prefix, sa, rc.suffix,
					dc.prefix, dc.suffix,
					ac.prefix, sb, ac.suffix,
				); err != nil {
					return err
				}
			}
		}
		if !enc.equal {
			note := enc.note
			if !anyPrinted {
				note = "ciphertext differs; pass --key to decrypt and compare payloads"
			}
			return dimStyle.fprintf(w, "  (%s)\n", note)
		}
		return nil
	}
	return dimStyle.fprintf(w, "  %s\n", enc.note)
}

func formatByteSize(n int) string {
	if n < 0 {
		return "invalid"
	}
	return fmt.Sprintf("%d bytes", n)
}

func renderPlaintextDiff(w io.Writer, p *plaintextDiff, showAll bool) error {
	if p.note != "" {
		return dimStyle.fprintf(w, "  %s\n", p.note)
	}
	if p.bothObject {
		return renderFieldDiffs(w, p.fields, 1, showAll)
	}
	if p.bothJSON {
		oldText := formatDiffJSONValue(p.oldVal)
		newText := formatDiffJSONValue(p.newVal)
		if p.equal {
			return dimStyle.fprintln(w, "    "+oldText)
		}
		if err := diffRemoveStyle.fprintln(w, "  - "+oldText); err != nil {
			return err
		}
		return diffAddStyle.fprintln(w, "  + "+newText)
	}
	oldText := escapeCertText(string(p.oldRaw))
	newText := escapeCertText(string(p.newRaw))
	if p.equal {
		return dimStyle.fprintln(w, "    "+oldText)
	}
	if err := diffRemoveStyle.fprintln(w, "  - "+oldText); err != nil {
		return err
	}
	return diffAddStyle.fprintln(w, "  + "+newText)
}

func hasVisibleFields(fields []fieldDiff, showAll bool) bool {
	if showAll {
		return len(fields) > 0
	}
	for _, f := range fields {
		if f.status != diffUnchanged {
			return true
		}
	}
	return false
}

func renderFieldDiffs(w io.Writer, fields []fieldDiff, depth int, showAll bool) error {
	indent := strings.Repeat("  ", min(depth, maxIndentDepth)) // see maxIndentDepth
	kc := keyStyle.wrap()
	ac := diffAddStyle.wrap()
	rc := diffRemoveStyle.wrap()
	ch := diffChangeStyle.wrap()
	dc := dimStyle.wrap()

	for _, f := range fields {
		if f.status == diffUnchanged && !showAll {
			continue
		}
		key := formatDiffKey(f.key)

		switch f.status {
		case diffUnchanged:
			if len(f.children) > 0 {
				if _, err := fmt.Fprintf(w, "%s  %s%s:%s\n", indent, dc.prefix, key, dc.suffix); err != nil {
					return err
				}
				if err := renderFieldDiffs(w, f.children, depth+1, showAll); err != nil {
					return err
				}
				continue
			}
			val := formatFieldDisplayValue(f.oldVal, f.oldTime)
			if _, err := fmt.Fprintf(w, "%s  %s%s: %s%s\n", indent, dc.prefix, key, val, dc.suffix); err != nil {
				return err
			}

		case diffAdded:
			val := formatFieldDisplayValue(f.newVal, f.newTime)
			if _, err := fmt.Fprintf(w, "%s%s+%s %s%s%s: %s%s%s\n",
				indent,
				ac.prefix, ac.suffix,
				kc.prefix, key, kc.suffix,
				ac.prefix, val, ac.suffix,
			); err != nil {
				return err
			}

		case diffRemoved:
			val := formatFieldDisplayValue(f.oldVal, f.oldTime)
			if _, err := fmt.Fprintf(w, "%s%s-%s %s%s%s: %s%s%s\n",
				indent,
				rc.prefix, rc.suffix,
				kc.prefix, key, kc.suffix,
				rc.prefix, val, rc.suffix,
			); err != nil {
				return err
			}

		case diffChanged:
			if len(f.children) > 0 {
				if _, err := fmt.Fprintf(w, "%s%s~%s %s%s%s:\n",
					indent,
					ch.prefix, ch.suffix,
					kc.prefix, key, kc.suffix,
				); err != nil {
					return err
				}
				if err := renderFieldDiffs(w, f.children, depth+1, showAll); err != nil {
					return err
				}
				continue
			}

			oldText := formatFieldDisplayValue(f.oldVal, f.oldTime)
			newText := formatFieldDisplayValue(f.newVal, f.newTime)
			deltaSuffix := ""
			if f.deltaText != "" {
				deltaSuffix = " " + dc.prefix + "(" + f.deltaText + ")" + dc.suffix
			}

			if useTwoLineChange(f.oldVal, f.newVal, oldText, newText) {
				if _, err := fmt.Fprintf(w, "%s%s~%s %s%s%s:%s\n",
					indent,
					ch.prefix, ch.suffix,
					kc.prefix, key, kc.suffix,
					deltaSuffix,
				); err != nil {
					return err
				}
				if _, err := fmt.Fprintf(w, "%s  %s- %s%s\n", indent, rc.prefix, oldText, rc.suffix); err != nil {
					return err
				}
				if _, err := fmt.Fprintf(w, "%s  %s+ %s%s\n", indent, ac.prefix, newText, ac.suffix); err != nil {
					return err
				}
				continue
			}

			if _, err := fmt.Fprintf(w, "%s%s~%s %s%s%s: %s%s%s %s->%s %s%s%s%s\n",
				indent,
				ch.prefix, ch.suffix,
				kc.prefix, key, kc.suffix,
				rc.prefix, oldText, rc.suffix,
				dc.prefix, dc.suffix,
				ac.prefix, newText, ac.suffix,
				deltaSuffix,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

// useTwoLineChange puts arrays, objects, and long values on separate -/+ lines
// so vertical comparison stays readable instead of wrapping mid-value.
func useTwoLineChange(oldVal, newVal any, oldText, newText string) bool {
	if isCompositeJSON(oldVal) || isCompositeJSON(newVal) {
		return true
	}
	return len(oldText)+len(newText) > 100
}

func isCompositeJSON(v any) bool {
	switch v.(type) {
	case []any, map[string]any:
		return true
	}
	return false
}

// formatDiffKey returns k bare when it is safe, unambiguous printable ASCII,
// and JSON-quoted (and control-escaped) otherwise so control characters,
// newlines, colons, or whitespace in a claim name cannot forge diff lines.
func formatDiffKey(k string) string {
	if isBareDiffKey(k) {
		return k
	}
	return formatDiffJSONValue(k)
}

func isBareDiffKey(k string) bool {
	if k == "" {
		return false
	}
	for i := range len(k) {
		b := k[i]
		if b <= 0x20 || b >= 0x7f || b == ':' || b == '"' || b == '\'' || b == '\\' {
			return false
		}
	}
	return true
}

func formatFieldDisplayValue(val any, t *time.Time) string {
	if t != nil {
		displayT := t.In(displayLocation)
		if displayT.Year() < 0 || displayT.Year() > 9999 {
			displayT = *t
		}
		return displayT.Format(time.RFC3339Nano) + " (" + formatDiffJSONValue(val) + ")"
	}
	return formatDiffJSONValue(val)
}

// formatDiffJSONValue encodes a decoded JSON value compactly on one line,
// preserving exact json.Number literals and escaping terminal control/bidi
// sequences.
func formatDiffJSONValue(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return escapeCertText(fmt.Sprint(v))
	}
	line := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return escapeFormattedJSONControls(line)
}

// --- JSON Renderer -----------------------------------------------------------

type fieldDiffJSON struct {
	Key          string          `json:"key"`
	Status       diffStatus      `json:"status"`
	Old          *any            `json:"old,omitempty"`
	New          *any            `json:"new,omitempty"`
	Value        *any            `json:"value,omitempty"`
	Children     []fieldDiffJSON `json:"children,omitempty"`
	DeltaSeconds *int64          `json:"deltaSeconds,omitempty"`
}

type signatureDiffJSON struct {
	Equal       bool   `json:"equal"`
	TokenA      string `json:"tokenA,omitempty"`
	TokenB      string `json:"tokenB,omitempty"`
	TokenAValid *bool  `json:"tokenAValid,omitempty"`
	TokenBValid *bool  `json:"tokenBValid,omitempty"`
}

type encryptedDiffJSON struct {
	Equal  bool          `json:"equal"`
	TokenA *jweEncrypted `json:"tokenA,omitempty"`
	TokenB *jweEncrypted `json:"tokenB,omitempty"`
	Note   string        `json:"note,omitempty"`
}

type plaintextDiffJSON struct {
	Equal  bool            `json:"equal"`
	Fields []fieldDiffJSON `json:"fields,omitempty"`
	Old    *any            `json:"old,omitempty"`
	New    *any            `json:"new,omitempty"`
	Value  *any            `json:"value,omitempty"`
	// Encoding is "base64url" when either payload is not valid UTF-8; it then
	// applies to every value here, so the two sides stay comparable.
	Encoding string `json:"encoding,omitempty"`
	Note     string `json:"note,omitempty"`
}

type sdjwtDiffJSON struct {
	Equal          bool           `json:"equal"`
	TokenAProblem  string         `json:"tokenAProblem,omitempty"`
	TokenBProblem  string         `json:"tokenBProblem,omitempty"`
	KeyBinding     *layerDiffJSON `json:"keyBinding,omitempty"`
	KeyBindingNote string         `json:"keyBindingNote,omitempty"`
}

type layerDiffJSON struct {
	Equal             bool               `json:"equal"`
	TokenA            string             `json:"tokenA"`
	TokenB            string             `json:"tokenB"`
	Header            []fieldDiffJSON    `json:"header,omitempty"`
	ProtectedHeader   []fieldDiffJSON    `json:"protectedHeader,omitempty"`
	Payload           []fieldDiffJSON    `json:"payload,omitempty"`
	RawPayload        *plaintextDiffJSON `json:"rawPayload,omitempty"`
	Signature         *signatureDiffJSON `json:"signature,omitempty"`
	SDJWT             *sdjwtDiffJSON     `json:"sdJwt,omitempty"`
	JSONSerialization []fieldDiffJSON    `json:"jsonSerialization,omitempty"`
	Encrypted         *encryptedDiffJSON `json:"encrypted,omitempty"`
	DecryptedPayload  *plaintextDiffJSON `json:"decryptedPayload,omitempty"`
	Nested            *layerDiffJSON     `json:"nested,omitempty"`
}

// renderDiffJSON writes the machine-readable JSON diff and returns any outcome
// sentinel (errInvalidSignature or errTokensDiffer).
func renderDiffJSON(w io.Writer, a, b *tokenLayer, d *layerDiff, opts diffRenderOpts) error {
	out := buildLayerDiffJSON(d, opts.showAll)
	if err := writeJSON(w, out); err != nil {
		return err
	}
	return diffOutcomeError(a, b, d, opts.exitCode)
}

func buildLayerDiffJSON(d *layerDiff, showAll bool) *layerDiffJSON {
	out := &layerDiffJSON{
		Equal:  d.equal,
		TokenA: d.tokenAType,
		TokenB: d.tokenBType,
	}

	headerDiffs := buildFieldDiffsJSON(d.header, showAll)
	if d.headerLabel == "Protected Header" {
		out.ProtectedHeader = headerDiffs
	} else {
		out.Header = headerDiffs
	}

	if (d.tokenAType == "jwt" || d.tokenAType == "sd-jwt") && !d.typeMismatch {
		out.Payload = buildFieldDiffsJSON(d.payload, showAll)
	}

	if d.signature != nil {
		sig := &signatureDiffJSON{
			Equal:  d.signature.equal,
			TokenA: d.signature.sigA,
			TokenB: d.signature.sigB,
		}
		if d.signature.verdictA != nil {
			v := d.signature.verdictA.valid
			sig.TokenAValid = &v
		}
		if d.signature.verdictB != nil {
			v := d.signature.verdictB.valid
			sig.TokenBValid = &v
		}
		out.Signature = sig
	}

	if d.encrypted != nil {
		out.Encrypted = &encryptedDiffJSON{
			Equal:  d.encrypted.equal,
			TokenA: d.encrypted.partsA,
			TokenB: d.encrypted.partsB,
			Note:   d.encrypted.note,
		}
	}

	if d.rawPayload != nil {
		out.RawPayload = buildPlaintextDiffJSON(d.rawPayload, showAll)
	}
	if d.decryptedPayload != nil {
		out.DecryptedPayload = buildPlaintextDiffJSON(d.decryptedPayload, showAll)
	}
	if d.jsonSer != nil {
		out.JSONSerialization = buildFieldDiffsJSON(d.jsonSer, showAll)
	}
	if d.sd != nil {
		sd := &sdjwtDiffJSON{
			Equal:          d.sd.equal,
			TokenAProblem:  d.sd.problemA,
			TokenBProblem:  d.sd.problemB,
			KeyBindingNote: d.sd.kbNote,
		}
		if d.sd.kb != nil {
			sd.KeyBinding = buildLayerDiffJSON(d.sd.kb, showAll)
		}
		out.SDJWT = sd
	}

	if d.nested != nil {
		out.Nested = buildLayerDiffJSON(d.nested, showAll)
	}

	return out
}

func buildPlaintextDiffJSON(p *plaintextDiff, showAll bool) *plaintextDiffJSON {
	pj := &plaintextDiffJSON{
		Equal: p.equal,
		Note:  p.note,
	}
	switch {
	case p.note != "":
	case p.bothObject:
		pj.Fields = buildFieldDiffsJSON(p.fields, showAll)
	case p.bothJSON:
		if p.equal {
			if showAll {
				v := p.oldVal
				pj.Value = &v
			}
		} else {
			o, n := p.oldVal, p.newVal
			pj.Old = &o
			pj.New = &n
		}
	default:
		text := func(b []byte) string { return string(b) }
		if !utf8.Valid(p.oldRaw) || !utf8.Valid(p.newRaw) {
			text = base64.RawURLEncoding.EncodeToString
			if !p.equal || showAll {
				pj.Encoding = encodingBase64URL
			}
		}
		if p.equal {
			if showAll {
				var v any = text(p.oldRaw)
				pj.Value = &v
			}
		} else {
			var o any = text(p.oldRaw)
			var n any = text(p.newRaw)
			pj.Old = &o
			pj.New = &n
		}
	}
	return pj
}

func buildFieldDiffsJSON(fields []fieldDiff, showAll bool) []fieldDiffJSON {
	var out []fieldDiffJSON
	for _, f := range fields {
		if f.status == diffUnchanged && !showAll {
			continue
		}
		entry := fieldDiffJSON{
			Key:    f.key,
			Status: f.status,
		}
		switch f.status {
		case diffUnchanged:
			if len(f.children) > 0 {
				entry.Children = buildFieldDiffsJSON(f.children, showAll)
			} else {
				v := f.oldVal
				entry.Value = &v
			}
		case diffAdded:
			v := f.newVal
			entry.New = &v
		case diffRemoved:
			v := f.oldVal
			entry.Old = &v
		case diffChanged:
			if len(f.children) > 0 {
				entry.Children = buildFieldDiffsJSON(f.children, showAll)
			} else {
				o, n := f.oldVal, f.newVal
				entry.Old = &o
				entry.New = &n
				entry.DeltaSeconds = f.deltaSeconds
			}
		}
		out = append(out, entry)
	}
	return out
}
