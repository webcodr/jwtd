# x5c Certificate Inspection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show `x5c` certificate chains readably in the human and `--json` output.

**Architecture:** `certs.go` turns a header's `x5c` (plus `x5t`/`x5t#S256`) into `[]certSummary`. `renderJWSHuman`/`renderLayerHuman` print a `Certificates` section from it, and `layerJSON` encodes it. Nothing about verification changes.

**Tech Stack:** Go standard library (`crypto/x509`, `crypto/sha256`, `crypto/sha1`).

**Spec:** `docs/superpowers/specs/2026-11-29-x5c-certificates-design.md`

## Global Constraints

- Output for tokens without `x5c` is byte-identical; the existing suite is the oracle.
- A malformed `x5c` never makes decoding fail.
- Certificate strings are printed through `escapeTerminalText`.
- Validity notes use `timeNow`, `humanizeSeconds`/`secondsBetween`, and `displayLocation`.
- The chain is never used as a verification key.

## Review Focus

1. **`x5c` entries in base64url, or with whitespace.** RFC 7515 says standard base64. Accept standard base64 only; a base64url entry becomes a `not a certificate` row, not a crash. The test goes in Task 1.
2. **A certificate subject holding ESC/bidi bytes** prints escaped. The test goes in Task 2.
3. **`--at`** moves the expired / not-yet-valid notes. The test goes in Task 2.
4. **A nested JWE wrapping a JWS with `x5c`** shows certificates in the nested section. The test goes in Task 2.
5. **`x5c` as a string or number instead of an array** gives a one-line note and the decode still succeeds. The test goes in Task 1.

---

### Task 1: Summarize x5c

**Files:** Create `certs.go`, `certs_test.go`; add a self-signed and a CA-signed chain helper to `helpers_test.go` (built with `x509.CreateCertificate`).

**Interfaces:**
- Produces:
  - `type certSummary struct { Subject, Issuer, Serial string; NotBefore, NotAfter time.Time; PublicKey string; SANs []string; SHA256 string; SelfIssued bool; Err string }`
  - `type certChain struct { Certs []certSummary; Note string; X5tS256Match, X5tMatch *bool }`
  - `func summarizeX5C(header map[string]any) *certChain`, which returns nil when there is no `x5c` member.

- [ ] **Step 1: Write the failing tests.**
  - `TestSummarizeX5C`, table-driven:
    - no `x5c` → nil;
    - a two-certificate chain → subject, issuer, `RSA 2048` / `ECDSA P-256` / `Ed25519`, SANs, the SHA-256 base64url equal to `base64.RawURLEncoding` of `sha256(der)`, and `SelfIssued` on the root only;
    - an `x5c` string → `Note` set, `Certs` empty;
    - a non-base64 entry → that entry's `Err` set, the others intact;
    - a base64url entry with `-`/`_` → `Err`;
    - `x5t#S256` matching / not matching the leaf → `X5tS256Match` true / false;
    - `x5t` (SHA-1) the same.
- [ ] **Step 2: Run them to see them fail.** Run `go test -run TestSummarizeX5C ./...`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement `certs.go`.**
- [ ] **Step 4: Run the tests to see them pass.** Expected: PASS.
- [ ] **Step 5: Commit** with `feat: summarize x5c certificate chains`.

### Task 2: Render certificates

**Files:** Modify `output.go` (`renderJWSHuman`, `renderLayerHuman`, a new `printCertificates`) and `jsonout.go` (`jwtJSON`/`jweJSON` `Certificates`, `layerJSON`). Test in `output_test.go` and `jsonout_test.go`.

- [ ] **Step 1: Write the failing tests.**
  - `TestRenderCertificates_Human`, a JWS with a two-certificate `x5c` chain. With `pinTime` set after the leaf's `NotAfter`, the stripped output has `Certificates` after the header block and before `Payload`, plus `[0] leaf`, `Subject:`, `Valid:`, `expired`, and `[1] root`.
  - `TestRenderCertificates_EscapesSubject`: a subject CN containing `\x1b[31m` produces no raw ESC.
  - `TestRenderCertificates_NestedJWE`: a certificate section inside the nested render.
  - `TestDecodeJWTJSON_Certificates`: `certificates[0].subject`, `notAfter` in RFC 3339, and `x5tS256Matches`.
  - `TestRenderCertificates_MalformedX5CDoesNotFail`: `x5c: "nope"` gives err nil and output containing the note.
- [ ] **Step 2: Run them to see them fail.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the full suite.** Run `go test -count=1 ./...`. Expected: PASS, and existing output unchanged.
- [ ] **Step 5: Commit** with `feat: show x5c certificates in human and json output`.

### Task 3: Docs

**Files:** `README.md`, `site/index.html`, `site_test.go` (pin `Inspect embedded certificates`), `AGENTS.md`, `docs/feature-ideas.md`.

- [ ] **Step 1: Pin the site copy.** Run the test and expect FAIL.
- [ ] **Step 2: Write the docs.** They must state that the chain is shown only and never used to verify anything.
- [ ] **Step 3: Run the checks.** Run `go test -count=1 ./...` and `gofmt -l .`.
- [ ] **Step 4: Commit** with `docs: document x5c certificate inspection`.
