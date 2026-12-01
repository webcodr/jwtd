package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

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
		EncryptedKeyBytes: base64URLLen(parts[1]),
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
		if va, vb := a.innermostVerdict(), b.innermostVerdict(); va != nil || vb != nil {
			d.signature = &signatureDiff{
				equal:    false,
				verdictA: va,
				verdictB: vb,
			}
			if a.jws != nil {
				d.signature.sigA = a.jws.parts[2]
			} else if a.sdjwt != nil {
				d.signature.sigA = a.sdjwt.issuer.parts[2]
			}
			if b.jws != nil {
				d.signature.sigB = b.jws.parts[2]
			} else if b.sdjwt != nil {
				d.signature.sigB = b.sdjwt.issuer.parts[2]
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
		return &layerDiff{
			equal:        headerEqual && payloadEqual && sigEqual,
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
		}
	}

	if a.jws != nil || a.jsonJWS != nil {
		hdrA, hdrB := tokenLayerHeader(a), tokenLayerHeader(b)
		header, headerEqual := diffMaps(hdrA, hdrB, false)

		sigA, sigB := layerSigString(a), layerSigString(b)
		sigEqual := sigA == sigB
		sigDiff := &signatureDiff{
			equal:    sigEqual,
			sigA:     sigA,
			sigB:     sigB,
			verdictA: a.innermostVerdict(),
			verdictB: b.innermostVerdict(),
		}

		claimsA, rawA := layerClaimsOrRaw(a)
		claimsB, rawB := layerClaimsOrRaw(b)
		if claimsA != nil && claimsB != nil {
			payload, payloadEqual := diffMaps(claimsA, claimsB, true)
			return &layerDiff{
				equal:        headerEqual && payloadEqual && sigEqual,
				tokenAType:   "jwt",
				tokenBType:   "jwt",
				headerLabel:  "Header",
				header:       header,
				headerEqual:  headerEqual,
				payload:      payload,
				payloadEqual: payloadEqual,
				signature:    sigDiff,
			}
		}

		pEqual := bytes.Equal(rawA, rawB)
		return &layerDiff{
			equal:       headerEqual && pEqual && sigEqual,
			tokenAType:  "jwt",
			tokenBType:  "jwt",
			headerLabel: "Header",
			header:      header,
			headerEqual: headerEqual,
			decryptedPayload: &plaintextDiff{
				equal:  pEqual,
				oldRaw: rawA,
				newRaw: rawB,
			},
			signature: sigDiff,
		}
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

	if !a.decrypted && !b.decrypted {
		rawEqual := a.jweToken == b.jweToken
		partsA := jweEncryptedFromToken(a.jweToken)
		if a.jweJSON != nil {
			partsA = jsonJWEParts(a.jweJSON)
		}
		partsB := jweEncryptedFromToken(b.jweToken)
		if b.jweJSON != nil {
			partsB = jsonJWEParts(b.jweJSON)
		}
		d.encrypted = &encryptedDiff{
			equal:   rawEqual,
			bothRaw: true,
			partsA:  partsA,
			partsB:  partsB,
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
			partsA: jweEncryptedFromToken(a.jweToken),
			partsB: jweEncryptedFromToken(b.jweToken),
			note:   note,
		}
		if va, vb := a.innermostVerdict(), b.innermostVerdict(); va != nil || vb != nil {
			d.signature = &signatureDiff{equal: false, verdictA: va, verdictB: vb}
		}
		d.equal = false
		return d
	}

	// Both JWEs are decrypted.
	if a.nested != nil && b.nested != nil {
		d.nested = diffLayers(a.nested, b.nested)
		switch {
		case a.nested.jws != nil && b.nested.jws != nil:
			d.nestedLabel = "Decrypted Payload (nested JWT)"
		case a.nested.sdjwt != nil && b.nested.sdjwt != nil:
			d.nestedLabel = "Decrypted Payload (nested SD-JWT)"
		case a.nested.jwe != nil && b.nested.jwe != nil:
			d.nestedLabel = "Decrypted Payload (nested JWE)"
		default:
			d.nestedLabel = "Decrypted Payload (nested token)"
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
		if va, vb := a.innermostVerdict(), b.innermostVerdict(); va != nil || vb != nil {
			d.signature = &signatureDiff{equal: false, verdictA: va, verdictB: vb}
		}
		d.equal = false
		return d
	}

	// Neither decrypted to a nested token; compare plaintexts.
	var valA, valB any
	errA := decodeJSON(a.plaintext, &valA)
	errB := decodeJSON(b.plaintext, &valB)
	if errA == nil && errB == nil {
		mapA, okA := valA.(map[string]any)
		mapB, okB := valB.(map[string]any)
		if okA && okB && mapA != nil && mapB != nil {
			fields, pEqual := diffMaps(mapA, mapB, true)
			d.decryptedPayload = &plaintextDiff{
				equal:      pEqual,
				bothObject: true,
				bothJSON:   true,
				fields:     fields,
			}
			d.equal = headerEqual && pEqual
			return d
		}
		pEqual := jsonEqual(valA, valB)
		d.decryptedPayload = &plaintextDiff{
			equal:    pEqual,
			bothJSON: true,
			oldVal:   valA,
			newVal:   valB,
		}
		d.equal = headerEqual && pEqual
		return d
	}

	pEqual := bytes.Equal(a.plaintext, b.plaintext)
	d.decryptedPayload = &plaintextDiff{
		equal:  pEqual,
		oldRaw: a.plaintext,
		newRaw: b.plaintext,
	}
	d.equal = headerEqual && pEqual
	return d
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

func diffOutcomeError(a, b *tokenLayer, d *layerDiff, exitCode bool) error {
	if f := a.signatureFailure(); f != nil {
		return fmt.Errorf("%w: token A: %s", errInvalidSignature, f.reason)
	}
	if f := b.signatureFailure(); f != nil {
		return fmt.Errorf("%w: token B: %s", errInvalidSignature, f.reason)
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
		if la.sig == nil && lb.sig == nil {
			continue
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := labelStyle.fprintln(w, "Signature"); err != nil {
			return err
		}
		if err := renderTokenVerdicts(w, la.sig, lb.sig); err != nil {
			return err
		}
	}
	return nil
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
		} else if d.decryptedPayload != nil && (!d.decryptedPayload.equal || showAll) {
			if err := sectionBreak(w, first); err != nil {
				return err
			}
			if err := labelStyle.fprintln(w, "Payload"); err != nil {
				return err
			}
			if err := renderPlaintextDiff(w, d.decryptedPayload, showAll); err != nil {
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
		return nil
	}

	// Both layers are JWE.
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

func (l *tokenLayer) hasVerdict() bool {
	for ; l != nil; l = l.nested {
		if l.sig != nil {
			return true
		}
	}
	return false
}

func layerSigString(l *tokenLayer) string {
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

func layerClaimsOrRaw(l *tokenLayer) (map[string]any, []byte) {
	if l.jws != nil {
		if l.jws.claims != nil {
			return map[string]any(l.jws.claims), nil
		}
		return nil, l.jws.rawPayload
	}
	if l.jsonJWS != nil {
		if l.jsonJWS.claims != nil {
			return map[string]any(l.jsonJWS.claims), nil
		}
		return nil, l.jsonJWS.rawPayload
	}
	return nil, nil
}

func (l *tokenLayer) innermostVerdict() *verdict {
	var found *verdict
	for ; l != nil; l = l.nested {
		if l.sig != nil {
			found = l.sig
		} else if l.jsonJWS != nil {
			for i := range l.jsonJWS.signatures {
				if s := l.jsonJWS.signatures[i].sig; s != nil {
					found = s
					if !s.valid {
						break
					}
				}
			}
		}
	}
	return found
}

// renderSideVerdicts prints signature verdicts when the two tokens have
// mismatched shapes (e.g. JWT vs JWE, or nested JWT vs plaintext JWE) so any
// verification check that ran is still shown.
func renderSideVerdicts(w io.Writer, a, b *tokenLayer, first *bool) error {
	va, vb := a.innermostVerdict(), b.innermostVerdict()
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
			if err := dimStyle.fprintf(w, "    %s\n", entry.v.reason); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderEncryptedDiff(w io.Writer, enc *encryptedDiff, showAll bool) error {
	if enc.bothRaw && enc.partsA != nil && enc.partsB != nil {
		rows := []struct {
			name string
			a, b int
		}{
			{"Encrypted Key", enc.partsA.EncryptedKeyBytes, enc.partsB.EncryptedKeyBytes},
			{"IV", enc.partsA.IVBytes, enc.partsB.IVBytes},
			{"Ciphertext", enc.partsA.CiphertextBytes, enc.partsB.CiphertextBytes},
			{"Auth Tag", enc.partsA.AuthTagBytes, enc.partsB.AuthTagBytes},
		}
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
	indent := strings.Repeat("  ", depth)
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
	Note   string          `json:"note,omitempty"`
}

type layerDiffJSON struct {
	Equal            bool               `json:"equal"`
	TokenA           string             `json:"tokenA"`
	TokenB           string             `json:"tokenB"`
	Header           []fieldDiffJSON    `json:"header,omitempty"`
	ProtectedHeader  []fieldDiffJSON    `json:"protectedHeader,omitempty"`
	Payload          []fieldDiffJSON    `json:"payload,omitempty"`
	Signature        *signatureDiffJSON `json:"signature,omitempty"`
	Encrypted        *encryptedDiffJSON `json:"encrypted,omitempty"`
	DecryptedPayload *plaintextDiffJSON `json:"decryptedPayload,omitempty"`
	Nested           *layerDiffJSON     `json:"nested,omitempty"`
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

	if d.decryptedPayload != nil {
		p := d.decryptedPayload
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
			if p.equal {
				if showAll {
					var v any = string(p.oldRaw)
					pj.Value = &v
				}
			} else {
				var o any = string(p.oldRaw)
				var n any = string(p.newRaw)
				pj.Old = &o
				pj.New = &n
			}
		}
		out.DecryptedPayload = pj
	}

	if d.nested != nil {
		out.Nested = buildLayerDiffJSON(d.nested, showAll)
	}

	return out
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
