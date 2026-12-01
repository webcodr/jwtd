# Code & Security Audit: jwtd (PRs #46–#49)

**Date:** 2026-12-01
**Commits:** `164363f..7f78eb4` (+6,298 / -138 lines across 17 files)
- **PR #46** (`302e287`, `26b1afe`, merged `98deb42`): `jwtd diff` subcommand for semantic token diffing
- **PR #47** (`4c46b96`, merged `0944f2f`): RFC 9901 SD-JWT decoding, verification, and Key Binding
- **PR #48** (`22b748d`, merged `e1a8868`): JWS/JWE JSON Serialization and raw non-JSON JWS payloads
- **PR #49** (`c55e9f8`, merged `7f78eb4`): `--stream` newline-delimited batch mode and interactive loop

**Scope:** `diff.go`, `diff_test.go`, `sdjwt.go`, `sdjwt_test.go`, `jsonser.go`, `jsonser_test.go`, `stream.go`, `stream_test.go`, `layers.go`, `main.go`, `extract.go`, `jsonout.go`, `output.go`, `jwe.go`, `README.md`, `AGENTS.md`.
**Method:** line-by-line code review, RFC 7515/7516/7797/9901 compliance check, `go-jose/v4` (`v4.1.9`) dependency source inspection, cross-feature interaction analysis, and `go test -race ./...` (passing).

---

## Verdict

The four features are cleanly structured and maintain most of `jwtd`'s core invariants (terminal escape sanitization across standard paths, exact `json.Number` handling, asymmetric-only `cnf.jwk` enforcement, bounded stdin reads, and withholding stdout on failed extractions).

However, the audit identified **5 High**, **5 Medium**, and **6 Low** findings—concentrated in three areas:
1. **RFC 7797 / 7515 §4.1.11 signature & claim confusion (`H1`):** ignoring `"b64": false` and `"crit"` lets a valid RFC 7797 unencoded JWS verify as `Signature: VALID` and `Claims: VALID` over a base64url-decoded substitute payload.
2. **Cross-feature gaps in `jwtd diff` (`H2`, `H5`):** PRs #47 (SD-JWT) and #48 (JSON Serialization / raw JWS) were only partially wired into `diff.go`, causing fail-open exit `0` on invalid SD-JWTs, false `"No differences."` / `"equal": true` results, and contradictory `VALID` stdout paired with a silent exit `1`.
3. **RFC 9901 & RFC 7515/7516 strictness gaps (`H3`, `H4`, `M1`–`M5`):** KB-JWT `alg: "none"`/MAC acceptance, `decryptJSONJWE` `kid` check ordering and O(N²) retries, multi-signature `openJSONJWS` key-miss semantics, mixed General/Flattened JSON envelopes, KB-JWT claim type checks, `cnf.jwk` `use`/`alg` constraints, and `\r`/`\n` in nested SD-JWT segments.

## Resolution

**Status: all findings fixed** (2026-12-01), in [#50](https://github.com/webcodr/jwtd/pull/50) (merge `9705ab9`) and [#51](https://github.com/webcodr/jwtd/pull/51) (merge `5c174f0`). Every fix carries regression tests that were confirmed to fail on the code before it.

| Finding | Fix | Commit | PR |
|---|---|---|---|
| H1 | Any `crit` header and any `b64` other than `true` refused in compact, raw, and JSON JWS | `c41a854` | #50 |
| H2 | `jwtd diff` never treats an unbound SD-JWT as equal, diffs Key Binding JWTs, and renders every failure that sets the exit code | `968148b` | #50 |
| H3 | KB-JWT `alg` `none`/`HS*` is a binding failure, also without `--key` | `9ed0d7c` | #50 |
| H4 | Every recipient `kid` checked up front; each distinct key tried once | `8bebc0c` | #50 |
| H5 | JWT vs raw JWS compared as payload bytes (`rawPayload`); every multi-signature header; JWE JSON unprotected header, AAD, recipient headers | `968148b` | #50 |
| M1 | Non-string `kid` fails hard on any entry; inapplicable entries are `not checked` instead of INVALID | `393fbd7` | #51 |
| M2 | Mixed General/Flattened envelopes refused | `9ed0d7c` | #50 |
| M3 | KB-JWT `iat`/`aud`/`nonce` type-checked | `9ed0d7c` | #50 |
| M4 | `cnf.jwk` `use` and `alg` honoured | `9ed0d7c` | #50 |
| M5 | Nested compact tokens must be pure token characters; JWE JSON parts strict base64url | `393fbd7` | #51 |
| L1 | CRLF at buffer boundary; `Line N:` labels on stream stderr; no stray interactive blank line | `751928f` | #51 |
| L2 | Unvisited disclosures shown `(not checked)` | `68cc3a6` | #51 |
| L3 | `printVerdict` escapes every reason | `784e582` | #51 |
| L4 | (a)–(f) JSON Serialization edge cases | `6dca866` | #51 |
| L5 | Indentation capped at 64 levels in the formatter and diff | `9d307ff` | #51 |
| L6 | Diff argument tokens resolved before stdin | `1f5e021` | #51 |

### Deviations from this report

- **H3 is Low, not High.** Without `--key` the KB-JWT signature is never verified by design, so `alg: "none"` behaves exactly like any other unchecked signature; with `--key`, `none`/`HS*` were already rejected. It was fixed for RFC 9901 compliance.
- **H4 is Medium, not High.** A skipped `kid` check never let the wrong key through: decryption succeeding is the AEAD's proof that the key was right. The amplification was bounded by go-jose's `p2c` cap of 1,000,000 and needs a `raw:` password plus an attacker-crafted token.
- **M2 keeps one exception.** go-jose's own `FullSerialize` writes a top-level `encrypted_key` equal to `recipients[0].encrypted_key` in every General JWE it produces. That redundant copy is accepted; any other top-level `encrypted_key` beside `recipients` is refused.
- **M5 was broader than reported.** A CR/LF inside a segment affected every compact token nested in a JWE, not only SD-JWT, so the check is in `openPlaintext` for all of them.
- **L5 was broader than reported.** The formatter had the same amplification as the diff renderer, and worse: a 40 KB token nested 5,000 levels deep rendered as 50 MB from a plain decode (now 1.3 MB).
- **Also found during the fixes:** an unknown `crit` was accepted independently of `b64` (fixed with H1), and verdict reasons in `jwtd diff` were printed unescaped (fixed with H2/L3).

---

## High Findings

### H1 — Ignored `"b64": false` and `"crit"` headers allow `Signature: VALID` + `Claims: VALID` on a substituted payload

**Severity:** High (signature/claim confusion, RFC 7515 §4.1.11 & RFC 7797 §3) · **PR:** #48 (and compact JWS path) · **Status:** fixed in #50 (`c41a854`)
**Locations:** `jsonser.go:112-240` (`parseJSONJWS`, `parseJWSJSONSignature`), `jsonser.go:502-554` (`parseRawCompactJWS`), `layers.go:125-130` (`openJSONJWS`), `main.go:689-747` (`parseUnverifiedJWT`)

Neither JWS JSON Serialization nor compact JWS checks for `"b64": false` (RFC 7797 unencoded payload option) or rejects unsupported `"crit"` header parameters (RFC 7515 §4.1.11). Both unconditionally base64url-decode the `payload` segment while computing the signing input as `protectedB64 + "." + payloadB64`.

**Impact:** Given a valid RFC 7797 JWS with protected header `{"alg":"RS256","b64":false,"crit":["b64"]}` whose unencoded ASCII payload happens to be `"eyJzdWIiOiJhZG1pbiJ9"`:
1. `jwtd` base64url-decodes the literal ASCII string into `{"sub":"admin"}` and parses it as a JWT claims set.
2. `protectedB64 + ".eyJzdWIiOiJhZG1pbiJ9"` matches the exact RFC 7797 signing input, so verification reports **`Signature: VALID`**.
3. `--verify-claims --sub admin` reports **`Claims: VALID`**, and `--claim sub` prints **`admin`** with exit `0`, even though the issuer signed an opaque ASCII string rather than a JWT claims object.

**Recommended fix:** Reject JWS tokens containing `"b64": false` (unless RFC 7797 is explicitly implemented without base64url-decoding) and fail closed on any unsupported `"crit"` header parameter (matching `go-jose`'s `checkNoCritical()` enforcement on JWEs).

---

### H2 — `jwtd diff` fails open on invalid SD-JWTs, ignores KB-JWTs, and contradicts `VALID` with a silent exit `1`

**Severity:** High (fail-open / contradictory security verdict) · **PR:** #46 + #47 · **Status:** fixed in #50 (`968148b`)
**Locations:** `diff.go:180-209` (`diffLayers`), `diff.go:619-630` (`diffOutcomeError`), `diff.go:634-650` (`renderVerdictSummary`), `diff.go:812-819` (`hasVerdict`), `diff.go:851-868` (`innermostVerdict`)

1. **Silent exit `0` on invalid disclosures or KB-JWT binding:** `diffOutcomeError` only checks `signatureFailure()` and never calls `sdjwtBindingFailure()`. Meanwhile `diffLayers` (`diff.go:182-189`) silently falls back to `issuer.claims` when `reconstructed == nil`. Diffing a valid SD-JWT (`<issuer>~`) against a tampered SD-JWT (`<same_issuer>~bm90LWpzb24~`) produces `headerEqual && payloadEqual && sigEqual == true` — printing `No differences.` (`"equal": true`) and exiting `0`, even with `--exit-code` and `--key`.
2. **Contradictory `VALID` stdout + silent exit `1` on invalid KB-JWT signature:** `diffLayers` (`diff.go:205-206`), `renderVerdictSummary`, `hasVerdict`, and `innermostVerdict` inspect only `l.sig` (issuer signature) and ignore `sdjwt.kb.sig`. Yet `diffOutcomeError` calls `signatureFailure()` (`layers.go:421`), which *does* check `sdjwt.kb.sig` and returns `errInvalidSignature` (silenced by `printExecutionError`). When the issuer signature verifies `VALID` and the KB-JWT signature is `INVALID`, `jwtd diff` prints `Token B: VALID` (and `"tokenBValid": true`), writes nothing to stderr, and exits `1`.
3. **KB-JWT differences invisible:** `diffLayers` computes `equal: headerEqual && payloadEqual && sigEqual` using only the issuer header, reconstructed claims, and issuer signature. Comparing an SD-JWT without a KB-JWT against one with a KB-JWT—or two SD-JWT+KBs with different `nonce`, `aud`, `iat`, `sd_hash`, or signatures—reports `No differences.` (`"equal": true`) and exits `0` under `--exit-code`.

**Recommended fix:** Check `sdjwtBindingFailure()` in `diffOutcomeError`, render SD-JWT disclosure/KB-JWT errors and KB-JWT diffs (including KB-JWT signature verdicts) in both human and `--json` output, and never treat an SD-JWT with failed disclosure binding as equal to a valid one. Also update `README.md` / `AGENTS.md` once aligned.

---

### H3 — SD-JWT Key Binding JWT accepts `alg: "none"` and symmetric MAC algorithms

**Severity:** High (RFC 9901 §4.3 compliance / weak-alg acceptance) · **PR:** #47 · **Status:** fixed in #50 (`9ed0d7c`); severity revised to Low, see Resolution
**Location:** `sdjwt.go:448-488` (`evaluateKeyBinding`)

RFC 9901 §4.3 states that the KB-JWT `alg` header parameter MUST NOT be `"none"` or a symmetric MAC algorithm (`HS256`/`HS384`/`HS512`). `parseUnverifiedJWT` (`main.go:730`) accepts both `"none"` (`jwt.SigningMethodNone`) and `HS*`, and `evaluateKeyBinding` never inspects `kbJWS.method.Alg()`.

**Impact:** Without `--key` (or on a nested SD-JWT inside a JWE where fallback verification skipped via `sigSkipped`), an SD-JWT+KB carrying a KB-JWT with `"alg": "none"` (empty signature) or `"alg": "HS256"` passes `evaluateKeyBinding` with zero problems and exits `0` across human, `--json`, extraction, and `--stream` modes. (When `--key` verifies the issuer signature, `verifyKeyBindingSignature` does reject `none`/`HS*` via `validMethodsForKey(pubKey)`.)

**Recommended fix:** In `evaluateKeyBinding`, reject `alg == "none"` and symmetric MAC algorithms (`HS256`, `HS384`, `HS512`) as a KB-JWT binding problem so it fails closed regardless of whether an issuer key was passed.

---

### H4 — `decryptJSONJWE` has a per-recipient `kid` check bypass and O(N²) decryption/disk-read amplification

**Severity:** High (fail-closed inconsistency & DoS amplification) · **PR:** #48 · **Status:** fixed in #50 (`8bebc0c`); severity revised to Medium, see Resolution
**Location:** `jsonser.go:422-461` (`decryptJSONJWE`)

1. **`headerKID` bypass via `DecryptMulti`:** `go-jose` v4.1.9's `ParseEncryptedJSON` (`jwe.go:275-279`) only sanitizes `mergedHeaders(nil)` (protected + shared unprotected), not per-recipient headers. `decryptJSONJWE` checks `headerKID(hdr)` lazily inside `for i := range meta.recipients`, but calls `jwe.DecryptMulti(key)` (`crypter.go:593`), which tries `key` against *all* recipients `0..N-1`:
   - If recipient `[0]` loads a key and `DecryptMulti` succeeds on recipient `[1]`, a malformed non-string `"kid": 123` on recipient `[1]` is bypassed.
   - Conversely, a non-string `"kid"` on recipient `[0]` aborts before trying a valid recipient `[1]`.
2. **O(N²) work on wrong key:** On an N-recipient JWE (up to `jose.MaxRecipients = 32`), each failed iteration re-reads `keyStr` from disk (`loadKeyForToken`) and runs `jwe.DecryptMulti(key)` across all `N` recipients—up to **32×32 = 1,024 decryption attempts** and 32 file reads (particularly costly when `PBES2-*` is used, which is enabled in `allKeyAlgorithms`).

**Recommended fix:** Validate `headerKID` for every recipient up front (or during `parseJSONJWE`), deduplicate key selector lookups / loaded keys across recipients, and avoid re-running `DecryptMulti` with an already-tried key.

---

### H5 — `jwtd diff` bugs on raw JWS, multi-signature JWS JSON, and JWE JSON Serialization

**Severity:** High (false equality, silent exit `1`, wrong JSON schema) · **PR:** #46 + #48 · **Status:** fixed in #50 (`968148b`)
**Locations:** `diff.go:112-129`, `diff.go:166-175`, `diff.go:211-306`, `diff.go:634-650`, `diff.go:812-868`, `diff.go:1286-1321`, `main.go:388-400`

1. **JWT vs. raw JWS drops JWT payload and falsely equals empty raw payload:** `layerClaimsOrRaw` (`diff.go:835-849`) returns `(claims, nil)` when `claims != nil`. Comparing a JWT `{"sub":"alice"}` against a raw JWS skips `diffMaps` and falls through to `bytes.Equal(rawA, rawB)` with `rawA == nil`. Token A's payload prints blank (`- ` / `"old": ""`), and if Token B has an empty raw payload (`[]byte{}`), `bytes.Equal(nil, []byte{})` evaluates to **`true`**.
2. **Multi-signature General JWS silent exit `1` and missing `--verify-key` note:** `openJSONJWS` (`layers.go:160-162`) leaves `l.sig == nil` whenever `len(jws.signatures) > 1`. Three callers inspect only `l.sig`:
   - `renderVerdictSummary` (`diff.go:636`): prints no `Signature` section on identical multi-sig tokens. If a signature failed, `diffOutcomeError` returns silenced `errInvalidSignature` -> stdout shows only `"No differences."` and exits `1` with zero explanation.
   - `hasVerdict()` (`diff.go:814`): returns `false` for nested multi-sig JWS inside JWEs, hiding nested verdicts when outer headers differ and inner tokens match.
   - `printVerificationNotesFor` (`main.go:396`): omits the fallback `--verify-key` hint for nested multi-sig JWS tokens.
3. **False `"No differences."` on multi-signature JWS JSON:** `tokenLayerHeader` (`diff.go:120-122`) returns only `signatures[0].header`, ignoring `signatures[1..N]` headers entirely. Changing unsigned `signatures[1].unprotected` (which does not change `sigB64`) reports `equal: true`. Merging `s.protected` and `s.unprotected` also erases the boundary between signed and unsigned header parameters.
4. **False `"No differences."` on JWE JSON Serialization:** `diffLayers` (`diff.go:260`) compares only `a.header` vs `b.header` (protected header), ignoring `jweJSON.unprotected`, `jweJSON.recipients`, and AEAD-authenticated `jweJSON.aad`. Two decrypted JWE JSON tokens with identical protected headers and plaintexts but different `aad`, `unprotected` headers, or `recipients` report `equal: true` (`"No differences."`) and exit `0` under `--exit-code`.
5. **Misnamed JSON diff field & minor omissions:** Storing raw/non-object JWS payloads in `d.decryptedPayload` (`diff.go:250`) makes `jwtd diff --json` emit `"decryptedPayload"` on unencrypted JWS tokens. Also, `diff.go:297-298` (asymmetric decryption) calls `jweEncryptedFromToken` without checking `jweJSON != nil`, and `diff.go:166-175` (type mismatch) omits `jsonJWS` when populating `sigA`/`sigB`.

---

## Medium Findings

### M1 — Multi-signature `openJSONJWS` downgrades `errNonStringKID` and conflates missing keys with `Signature: INVALID`

**Severity:** Medium (fail-closed inconsistency & multi-party usability) · **PR:** #48 · **Status:** fixed in #51 (`393fbd7`)
**Location:** `layers.go:117-158` (`openJSONJWS`)

When `len(jws.signatures) > 1` and at least one signature loads a key (`anyLoaded == true`):
- A non-string `"kid"` (`errNonStringKID`) on another signature entry is downgraded from a hard error into `s.sig = &verdict{valid: false}` (inconsistent with single-signature JWS, `decryptJSONJWE`, and `AGENTS.md`).
- A key-lookup miss (`errKIDNotFound` in a JWK Set, or passing a single signer's PEM key) marks the other signatures as `Signature: INVALID` / `"signatureValid": false` and forces exit `1`, making it impossible to verify one party's signature on a multi-party General JWS without holding every co-signer's key.

**Recommended fix:** Fail hard on `errNonStringKID` immediately (for every signature entry), and distinguish "no matching key for this signature entry" from cryptographic `INVALID` (or document clearly if all-signatures-must-verify is intentional, while keeping `errNonStringKID` fail-hard).

---

### M2 — Mixed General + Flattened JSON Serialization envelopes are accepted

**Severity:** Medium (RFC 7515 §7.2 / RFC 7516 §7.2 compliance) · **PR:** #48 · **Status:** fixed in #50 (`9ed0d7c`), with an exception, see Resolution
**Locations:** `jsonser.go:245-250` (`parseJSONJWE`), `jsonser.go:122-175` (`parseJSONJWS`)

- `parseJSONJWE` checks `_, hasTopEncKey := raw["encrypted_key"]` on line 247, but line 248 only rejects `hasRecipients && hasTopHeader`—forgetting `hasRecipients && hasTopEncKey`. (`go-jose`'s `sanitized` at `jwe.go:220-243` silently ignores top-level `encrypted_key` whenever `recipients` is non-empty.)
- `parseJSONJWS` rejects `signatures` combined with `signature`, but silently ignores top-level `protected` or `header` alongside `signatures`.

**Recommended fix:** Reject `hasRecipients && (hasTopHeader || hasTopEncKey)` in `parseJSONJWE`, and reject `hasSignatures` combined with top-level `protected` or `header` in `parseJSONJWS`.

---

### M3 — SD-JWT KB-JWT required claims (`iat`, `aud`, `nonce`) check key presence only, not types

**Severity:** Medium (RFC 9901 §4.3 compliance) · **PR:** #47 · **Status:** fixed in #50 (`9ed0d7c`)
**Location:** `sdjwt.go:456-460` (`evaluateKeyBinding`)

`evaluateKeyBinding` only checks `_, ok := kbJWS.claims[req]`. Malformed claims such as `"iat": "not-a-number"`, `"iat": null`, unrepresentable numeric `iat`, `"aud": null` / `123` / `""`, and `"nonce": null` / `123` / `""` all pass without error.

**Recommended fix:** Validate `iat` as a representable JSON numeric date via `claimTime`, and validate `aud` and `nonce` as non-empty strings (per RFC 9901 §4.3).

---

### M4 — `extractCNFPublicKey` ignores `cnf.jwk`'s `use` and `alg` constraints

**Severity:** Medium (key-usage constraint bypass) · **PR:** #47 · **Status:** fixed in #50 (`9ed0d7c`)
**Location:** `sdjwt.go:503-549` (`verifyKeyBindingSignature`, `extractCNFPublicKey`)

`extractCNFPublicKey` properly blocks symmetric `oct` (`[]byte`) keys and private keys (`!jwk.IsPublic()`), but returns only `jwk.Key` and discards `jwk.Use` and `jwk.Algorithm`. A `cnf.jwk` explicitly constrained to `"use": "enc"` or pinned to `"alg": "PS256"` will still verify a KB-JWT using `"RS256"`.

**Recommended fix:** Reject `jwk.Use != "" && jwk.Use != "sig"` and `jwk.Algorithm != "" && jwk.Algorithm != sd.kb.jws.method.Alg()`.

---

### M5 — `\r`/`\n` not rejected in nested SD-JWT Issuer/KB-JWT segments or JWE JSON base64url parts

**Severity:** Medium (terminal CR/LF injection via JWE-wrapped SD-JWT) · **PR:** #47 & #48 · **Status:** fixed in #51 (`393fbd7`), more broadly than recommended, see Resolution
**Locations:** `sdjwt.go:121-146, 588, 719`, `layers.go:333-337`, `jsonser.go:290-372`

`parseDisclosure` (`sdjwt.go:241`) rejects `\r\n` because Go's `base64.RawURLEncoding.DecodeString` ignores `\r` and `\n`, but `parseSDJWT` does not enforce this on `parts[0]` (issuer JWT) or `kbRaw` (KB-JWT). When an SD-JWT is nested inside a JWE, `openPlaintext` bypasses `sanitizeToken`, allowing raw `\r`/`\n` inside `parts[2]` to reach `printSignature` unescaped (enabling line overwrite/splitting in the terminal) and to be hashed verbatim into `kbHashInput`. Similarly, `parseJSONJWE` validates `protected` and `aad` with `decodeBase64URLStrict` but does not check `iv`, `ciphertext`, `tag`, or `encrypted_key`.

**Recommended fix:** Reject `\r\n` on `tokenStr` (or `parts[0]`/`kbRaw`) in `parseSDJWT` and apply `decodeBase64URLStrict` (or a line-break check) to JWE JSON base64url segments.

---

## Low / Defense-in-Depth Findings

| # | PR | Location | Finding | Status |
|---|---|---|---|---|
| L1 | #49 | `stream.go:220-242`, `stream.go:185-190`, `stream.go:297-299` | **`readBoundedLine` CRLF boundary & stream UX:** A line of exact length `maxBytes` ending in `\r\n` fails with "exceeds limit" if `\r` falls on the 4096-byte `bufio.Reader` boundary (`buf.Len() == maxBytes+1` with `ErrBufferFull`). Also, in `--stream` extraction mode (`--claim`/`--payload`/`--header`), failed verdicts written to stderr omit the line number (unlike parse errors), and `runInteractiveLines` prints a blank line even after a failed line wrote nothing to stdout. | fixed in #51 (`751928f`) |
| L2 | #47 | `sdjwt.go:203-212, 661` | **False `(unmatched)` noise on early reconstruction failure:** When `resolveObject` aborts on an error (`rerr != nil`), unvisited valid disclosures are still flagged as `"not referenced by any digest"` and tagged `(unmatched)`. Guarding lines 208–212 with `if rerr == nil` avoids false positives. | fixed in #51 (`68cc3a6`) |
| L3 | #46, #47 | `layers.go:391`, `main.go:482`, `extract.go:71`, `diff.go:903` | **Inconsistent `escapeCertText` on verdict reasons:** `claimsTarget()` returns `"SD-JWT disclosures are invalid: " + disclosureError` and passes it to `printVerdict` without `escapeCertText` (unlike `sdjwt.go:610` and `extract.go:55`); `renderTokenVerdicts` (`diff.go:903`) similarly prints `entry.v.reason` raw. Currently safe due to `%q` quoting at error construction, but breaks defense-in-depth. | fixed in #51 (`784e582`) |
| L4 | #48 | `jsonser.go:516, 678, 759, 812-815`, `jsonout.go:219`, `extract.go:105-107`, `layers.go:369, 379, 385` | **JSON Serialization edge-case polish:** (a) `parseRawCompactJWS` rejects `typ: "JWT"` but not `"application/jwt"`; (b) `claimsTarget()` says `"the decrypted payload is not a JSON claims set"` even on an unencrypted raw JWS; (c) JWE JSON only inspects `x5c` in `l.header` (protected), missing `x5c` in `unprotected` or per-recipient headers; (d) `jwsJSONSigOut.ProtectedHeader` has `omitempty`, dropping an explicitly present empty `"protected": "e30"` (`{}`) in `--json`; (e) `jsonJWEParts` sets `EncryptedKeyBytes: 0` for multi-recipient JWEs, making undecrypted diffs show `0 bytes -> 256 bytes`; (f) `--header` on JWE JSON with empty protected header returns only recipient 0's merged header. | fixed in #51 (`6dca866`) |
| L5 | #46 | `diff.go:1011` | **Quadratic indentation on deeply nested JSON:** `renderFieldDiffs` allocates `strings.Repeat("  ", depth)` per level; a ~60 KB payload nested near `encoding/json`'s 10,000-level limit triggers ~100 MB of indent allocations/output. | fixed in #51 (`9d307ff`) |
| L6 | #46 | `main.go:289-296` | **Interactive prompt ordering in `jwtd diff - ""`:** Prompts interactively for token A before validating that token B is non-empty (`errNoToken`). | fixed in #51 (`1f5e021`) |

---

## Verified Safe & Compliant

- **Terminal escaping (standard paths):** `diff.go` (`formatDiffKey`, `formatDiffJSONValue`, `escapeFormattedJSONControls`, `escapeCertText`), `sdjwt.go` (disclosure names/values/errors), `jsonser.go` (raw payloads, AAD, headers), and `extract.go` sanitize C0/ESC, DEL, C1, bidi overrides, and invalid UTF-8 properly.
- **Exact `json.Number` & explicit `null` preservation:** `jsonEqual` compares `json.Number` literals strictly; `fieldDiffJSON` (`Old`/`New`/`Value` as `*any`, `DeltaSeconds` as `*int64`), `sdDisclosureJSON.ClaimValue`, and `jwsJSONOut.Payload` preserve explicit `null` and `0` under `omitempty`.
- **Timestamp delta arithmetic:** `secondsBetween` and `formatTimeDelta` operate on Unix seconds rather than `time.Duration`, avoiding ±292-year saturation and handling negative fractional timestamps cleanly.
- **SD-JWT disclosure core:** Array vs. object lengths, `null`/trailing-JSON rejection, reserved `_sd`/`...`/`_sd_alg` checks, `_sd_alg` allowlist (`sha-256`/`sha-384`/`sha-512`), duplicate-digest/collision detection, `maxSDJWTDepth = 64` recursion bound, constant-time `sd_hash` over exact `tokenStr[:len(tokenStr)-len(kbRaw)]`, and issuer-authenticated asymmetric-only `cnf.jwk` check are all solid.
- **JSON Serialization whitespace & header disjointness:** `sanitizeToken` preserves internal whitespace when input starts with `{`; `mergeDisjointHeaders` rejects overlapping parameter names across protected/unprotected/recipient headers; `--alg` checks every signature and every recipient.
- **Stream mode core:** `runStream` skips blank lines, bounds lines by `maxStdinTokenBytes`, continues past malformed/invalid tokens, withholds stdout on failed extractions, emits valid compact NDJSON under `--json`, and exits nonzero via silenced `errStreamFailed`.

---

## Key Test Coverage Gaps

- **JWS (`jsonser_test.go` / `main_test.go`):** `"b64": false` and unsupported `"crit"` header rejection; mixed General + Flattened envelopes (`recipients` + `encrypted_key`, `signatures` + `protected`/`header`); multi-recipient `decryptJSONJWE` with non-string `kid` on recipient `[1]`; multi-signature `openJSONJWS` with partial key match and non-string `kid`.
- **SD-JWT (`sdjwt_test.go`):** KB-JWT with `alg: "none"` and `alg: "HS256"` (without `--key`); KB-JWT malformed claim types (`iat`, `aud`, `nonce`); `cnf.jwk` with `"use": "enc"` or mismatched `"alg"`; nested SD-JWT inside JWE containing `\r`/`\n` in issuer or KB segments; depth limit (`> maxSDJWTDepth`); non-array/non-string `_sd`.
- **Diff (`diff_test.go`):** SD-JWT diff with invalid disclosures, differing KB-JWTs, and valid issuer + invalid KB-JWT signature; JWS JSON diff (multi-signature, unprotected headers, raw/non-object payloads, JWT vs. raw JWS, `--json`); JWE JSON diff (`unprotected`, `recipients`, `aad`, asymmetric decryption); nested multi-signature JWS fallback verification note; `-` as token B and oversized/empty piped stdin.
- **Stream (`stream_test.go`):** `readBoundedLine` CRLF straddling the 4096-byte buffer boundary at exact `maxBytes`.
