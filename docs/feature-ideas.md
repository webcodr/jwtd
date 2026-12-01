# Feature ideas

Feature suggestions for `jwtd`, grounded in the current architecture and its
fail-closed, single-binary, security-first design. Grouped from quick ergonomic
wins to larger additions and deliberate scope expansions. Items keep their
numbers once assigned, because design docs under `docs/superpowers/` refer to
them by number.

## Status

| # | Idea | Status |
|---|------|--------|
| 1 | Strip `Authorization: Bearer ` prefix and surrounding quotes | Implemented in 5.8.0 |
| 2 | Additional claim validation flags | Implemented in 5.8.0 |
| 3 | Quiet / check-only mode | Implemented in 5.8.0 |
| 4 | Local timezone display and OIDC timestamp claims | Implemented in 5.8.0 |
| 5 | JWK Set disambiguation by `use` and `alg` | Implemented in 5.8.0 |
| 6 | Opt-in remote JWKS / OIDC discovery | Won't implement |
| 7 | Separate decryption and verification keys for nested tokens | Implemented in 5.9.0 |
| 8 | Native OpenSSH public key support | Implemented in 5.10.0 |
| 9 | Section and claim extraction | Implemented in 5.9.0 |
| 10 | Token diffing | Implemented (unreleased) |
| 11 | SD-JWT (RFC 9901) | Implemented (unreleased) |
| 12 | Inspect embedded `x5c` certificate chains | Implemented in 5.10.0 |
| 13 | JWS / JWE JSON Serialization | Implemented (unreleased) |
| 14 | Batch / stream and looping interactive mode | Implemented (unreleased) |
| 15 | Security lint / audit mode | Open (product decision) |
| 16 | Token creation and re-signing | Open (product decision) |

---

## Implemented

### 1. Strip `Authorization: Bearer ` prefix and surrounding quotes

Shipped in 5.8.0 — `main.go` (`sanitizeToken`)

Tokens pasted from browser DevTools, `curl -v`, or logs decode directly: an
optional case-insensitive `Authorization:` / `Bearer ` prefix and matching
surrounding single or double quotes are stripped, along with all whitespace.
Prefix-only input such as `Authorization: Bearer` is still rejected as
`no token provided`.

### 2. Additional claim validation flags

Shipped in 5.8.0 — `claims.go` (`claimChecks`, `validateClaimsSet`), `main.go`

Alongside `--verify-claims`, `--aud`, and `--iss`:

- `--sub <subject>` requires an exact `sub` match.
- `--leeway <duration>` (e.g. `30s`) tolerates clock skew on `exp`/`nbf`. A
  non-zero leeway implies `--verify-claims`.
- `--require-exp` fails when `exp` is absent.
- `--alg <alg>` pins the outermost `alg` header and fails closed before any key
  is loaded.
- `--at <rfc3339|unix>` evaluates timestamps and claim validity at a given
  instant, through the same `timeNow` clock the display annotations use.

### 3. Quiet / check-only mode (`-q` / `--quiet`)

Shipped in 5.8.0 — `main.go`

`-q` discards stdout while keeping exit codes and stderr diagnostics, for
scripting and CI checks (e.g. `jwtd -q -k pub.pem --verify-claims "$TOKEN"`).

### 4. Local timezone display and additional OIDC timestamp claims

Shipped in 5.8.0 — `output.go` (`formatTimestamps`, `isTimestampClaim`), `main.go` (`resolveDisplayLocation`)

`--local` shows timestamps in the system timezone and `--tz <IANA-zone>` in a
named one (backed by embedded `time/tzdata`); the default stays UTC. `auth_time`
and `updated_at` are formatted alongside `iat`, `exp`, and `nbf`. `--json` keeps
raw numeric timestamps.

### 5. JWK Set disambiguation by `use` and `alg`

Shipped in 5.8.0 — `keys.go` (`selectJWK`, `narrowJWKs`, `keySelector`)

When several JWK Set entries share a `kid`, or the token names none, the
candidates are narrowed by the expected `use` (`sig` for JWS, `enc` for JWE)
and the header `alg` before falling back to the first match. A `kid` that
matches nothing is still an error.

### 7. Separate decryption and verification keys for nested tokens (JWE → JWS)

Shipped in 5.9.0 — `layers.go` (`tokenKeys`, `openToken`, `tokenLayer`), `main.go`

- **Two keys.** `--verify-key` / `JWTD_VERIFY_KEY` verifies JWS signatures at
  any depth, while `--key` decrypts every JWE layer, so a signed-then-encrypted
  token (such as an encrypted OIDC ID token) is checked end to end.
  - Without a verification key, `--key` is offered for verification as before.
  - A stderr note points to `--verify-key` when that fallback leaves a nested
    signature unchecked or invalid.
- **An explicit `--verify-key` is never skipped.** If it cannot be used, or no
  signature is reached, the command fails, and an empty value is rejected. An
  unused `JWTD_VERIFY_KEY` only produces a note.
- **Claim validation** applies to the innermost claims set: a nested JWS's
  claims, or a decrypted JSON payload. Claims that cannot be reached are
  `Claims: INVALID`.
- **`--json`** for a JWE gains `nested` (the inner token, with its own
  `signatureValid`) and `claimsValid`.
- **One place for the key rules.** The token is opened once into layers before
  any output, and the human, `--json`, and extraction modes render that chain.

### 8. Native OpenSSH public key support

Shipped in 5.10.0 — `keys.go` (`parseSSHKey`, `sshCryptoKey`), via `golang.org/x/crypto/ssh`

`--key ~/.ssh/id_ed25519.pub` verifies directly. One-line keys,
`authorized_keys` entries with options, and RFC 4716 armor are read, and the
key maps to its JWS algorithms:

- `ssh-ed25519` verifies EdDSA.
- `ssh-rsa` verifies RS*/PS*.
- `ecdsa-sha2-nistp256/384/521` verify ES256/384/512.

Rules:

- **One key per file.** SSH keys carry no `kid`, so a file with several keys
  is an error rather than a guess.
- **Rejected types.** DSA, `sk-` security keys, and certificates are rejected
  by name. An OpenSSH private key is refused with a pointer to its `.pub` file.
- **Never an HMAC secret.** The key loads as a real public key, so the
  symmetric-secret boundary is untouched.

### 9. Section and claim extraction (`--header`, `--payload`, `--claim`)

Shipped in 5.9.0 — `extract.go` (`extractLayer`, `writeSelected`)

`--header`, `--payload`, and `--claim <name>` print one part of a token for
shell pipelines (`sub=$(jwtd -k pub.pem --claim sub "$TOKEN")`). Formatting:

- String claims print bare (like `jq -r`, escaped for the terminal).
- Other values print as compact JSON, and `--json` JSON-encodes everything.
- Claim names are top-level and taken literally, so a name containing dots is
  not read as a path.
- For a token nested inside a JWE, `--payload` and `--claim` read the innermost
  token.

Every requested check still runs, and **if one fails, nothing is printed to
stdout**: the verdict goes to stderr and the exit status is nonzero.

### 10. Token diffing (`jwtd diff <tokenA> <tokenB>`)

Implemented, unreleased — `diff.go` (`diffLayers`, `diffMaps`, `renderDiffHuman`, `renderDiffJSON`), `main.go` (`newDiffCommand`, `runDiff`)

Compares two JWTs or JWEs semantically by header, payload, nested layers, and
signature, showing only changes by default (`--all` includes unchanged fields)
and human-readable timestamp deltas (`+1h`, `-15m`, etc.) on `iat`, `exp`,
`nbf`, `auth_time`, and `updated_at`.

- Supports `--key`/`--verify-key` (and `JWTD_KEY`/`JWTD_VERIFY_KEY`) for JWE
  decryption and signature verification across both tokens (including JWK Set
  `kid` rotation), `-` to read one token from stdin, `--json` (with exact
  numbers and `deltaSeconds`), `--local`/`--tz`, `--color`, and `-q`/`--quiet`.
- Exits `0` on a valid diff by default, or `1` with `--exit-code` when tokens
  differ (and `1` when any signature verification fails).

### 11. SD-JWT (Selective Disclosure JWT, RFC 9901)

Implemented, unreleased — `sdjwt.go` (`parseSDJWT`, `verifyKeyBindingSignature`, `renderSDJWTHuman`, `buildSDJWTJSON`), `layers.go` (`openSDJWT`)

Decodes tilde-separated RFC 9901 SD-JWTs (`<issuer-jwt>~<disclosure1>~...~<kb-jwt>`),
verifies `_sd` and array `{"...": "<digest>"}` bindings recursively (`sha-256`,
`sha-384`, `sha-512`), merges selectively disclosed claims into the displayed
payload, lists each disclosure alongside the undisclosed/decoy digest count, and
renders any attached Key Binding JWT.

- Fails closed (`Disclosures: INVALID` / `Key Binding: INVALID`, nonzero exit,
  nothing printed on `--claim`/`--payload` extraction) on tampered, duplicate,
  conflicting, reserved, or unreferenced disclosures, unsupported `_sd_alg`, or
  invalid KB-JWT `typ`/`sd_hash`.
- Verifies KB-JWT signatures against `cnf.jwk` (asymmetric public keys only)
  strictly after the issuer-signed JWT verifies `VALID` against `--key` or
  `--verify-key`.
- Works across `--json`, `--verify-claims`, `--header`/`--payload`/`--claim`,
  JWE nesting, and `jwtd diff`.

### 12. Inspect embedded `x5c` certificate chains

Shipped in 5.10.0 — `certs.go` (`summarizeX5C`), `output.go` (`printCertificates`), `jsonout.go` (`certificatesJSON`)

A header's `x5c` chain is shown in a Certificates section after the header:
subject, issuer, serial, validity (on the `--at`/`--tz` clock), key, SANs, and
the SHA-256 thumbprint in `x5t#S256` form. `x5t#S256`/`x5t` headers are checked
against the leaf. Under `--json` the chain appears as `certificates`.

- **Never fails a JWS decode.** A malformed entry is shown as such. (A JWE's
  parser validates `x5c` itself, so a malformed one there is a parse error.)
- **Display only.** The chain is never used to verify the token, never
  validated, and `x5u` is never fetched.

### 13. JWS / JWE JSON Serialization (RFC 7515 / RFC 7516)

Implemented, unreleased — `jsonser.go` (`parseJSONSerialization`, `parseJSONJWS`, `parseJSONJWE`, `decryptJSONJWE`, `parseRawCompactJWS`), `layers.go` (`openJSONJWS`, `openJSONJWE`), `main.go` (`sanitizeToken`, `verifySigningInput`)

Supports Flattened and General JSON Serialization for both JWS (including
multi-signature envelopes with per-signature verification) and JWE (including
multi-recipient envelopes decrypted via `DecryptMulti`, shared unprotected
headers, and AAD), as well as raw non-JSON JWS payloads permitted by RFC 7515.

- Enforces disjoint header parameter names across protected and unprotected
  headers, preserves whitespace inside JSON string values during input
  sanitization, and reuses the `validMethodsForKey` algorithm allowlist.
- Preserves existing strict compact-JWT rejections for `typ: "JWT"`,
  malformed/trailing `{...}` JSON objects, and literal `null`/array payloads.

### 14. Batch / stream and looping interactive mode

Implemented, unreleased — `stream.go` (`runStream`, `readBoundedLine`, `runInteractiveLoop`, `processToken`), `main.go` (`--stream`), `jsonout.go` (`decodeLayerNDJSON`)

- **`--stream` over piped stdin**: reads newline-delimited tokens (skipping
  blank lines, stripping `Authorization: Bearer ` and quotes per line, bounded
  by `maxStdinTokenBytes` per line), separates human output with `---`, emits
  compact NDJSON under `--json`, continues past individual failures (reporting
  line numbers on stderr and withholding stdout on failed extractions), and
  exits nonzero at EOF if any token failed. Keeps default stdin unchanged for
  wrapped multi-line tokens and pretty-printed JSON Serialization.
- **`--stream` on an interactive TTY**: loops with readline until an empty
  line, `exit`/`quit`, Ctrl+D, or Ctrl+C, keeping bare `jwtd` single-shot.

---

## Scope-expanding ideas (deliberate product decisions)

### 15. Security lint / audit mode (`--lint` or `--audit`)

Flag common JWT/JWE pitfalls without breaking normal decode: `alg: none`,
deprecated JWE key algorithms (`RSA1_5`), missing `exp`, unusually long token
lifetimes, remote header pointers (`jku`, `x5u`), or token sizes exceeding
common HTTP header/cookie limits (4 KB / 8 KB).

### 16. Token creation and re-signing (`jwtd encode` / `jwtd sign`)

Craft test tokens or edit a decoded token's claims and re-sign with a local
development key. Frequently requested for local dev workflows, though it
expands `jwtd` beyond a strictly read/inspect/verify/decrypt tool — worth
weighing against keeping the CLI's focused scope.

---

## Won't implement

### 6. Opt-in remote JWKS / OIDC discovery (`--jwks` / `--oidc`)

**Decision: won't implement.** jwtd contains no network code, and that is a
guarantee worth more than the convenience: with nothing that opens a
connection, jwtd can never leak a token, whatever the flags, the token's
headers (`jku`, `x5u`, `iss`), or a future bug. A remote-key feature would also
bring its own attack surface (SSRF, TLS policy, timeouts, response-size caps)
into a tool that has none today.

The workflow is covered without it. `--key` accepts any readable file,
including a process substitution, so `curl` does the fetching and only the key
set is downloaded:

```sh
jwtd --key <(curl -fsSL https://issuer.example/.well-known/jwks.json) "$TOKEN"
jwtd --key (curl -fsSL https://issuer.example/.well-known/jwks.json | psub) "$TOKEN"   # fish
```

The README's "Keys from a provider (JWKS)" section and the website document
this, including OIDC discovery through `jq`.

The original proposal was an explicit `--jwks <https-url>` flag, plus
optionally `--oidc <issuer>` to resolve
`<issuer>/.well-known/openid-configuration` → `jwks_uri`, so that tokens from
Auth0, Okta, Cognito, Keycloak, Google, or GitHub Actions could be verified
without downloading the JWKS by hand.
