# Inspect embedded `x5c` certificate chains

Feature idea #12 in `docs/feature-ideas.md`. Small change. The user picked
option A (a section shown automatically) and handed every other call to the
builder; those are marked **(call)**.

## Intent

When a token's header carries an `x5c` chain, show each certificate in readable
form instead of an opaque base64 blob. Tokens that do this include Apple App
Store server notifications, Play Integrity attestations, and the FIDO MDS blob.

## Goals

- **A `Certificates` section**, printed right after the `Header` (JWS) or
  `Protected Header` (JWE) section, whenever that header has `x5c`. Each layer
  of a nested token shows its own. Output for tokens without `x5c` is
  byte-identical to today.
- **Per certificate**:
  - its index and role: `[0] leaf`, `[1]`, …, and `root` when the last
    certificate is self-issued **(call)**;
  - `Subject`, `Issuer`, and `Serial` (hex);
  - `Valid`: not-before → not-after in `displayLocation`, with an `expired 3d
    ago` / `not yet valid, in 5m` note on the same `timeNow` clock as the claim
    annotations, so `--at` and `--tz` apply;
  - `Key`: `RSA 2048`, `ECDSA P-256`, or `Ed25519`;
  - `SANs`: DNS, email, IP, and URI names, omitted when there are none;
  - `SHA-256`: the thumbprint in `x5t#S256` form (base64url), so it compares
    directly with that header **(call)**.
- **Thumbprint headers**: when the header has `x5t#S256` and/or `x5t`, a line
  says whether each matches the leaf certificate.
- **`--json`**: the `jwtJSON`/`jweJSON` object gains `certificates` (omitted
  when there is no `x5c`). This is an array of objects with:
  - `subject`, `issuer`, `serialNumber`;
  - `notBefore`, `notAfter` (RFC 3339 UTC; certificate times are not claims, so
    the raw-number rule does not apply) **(call)**;
  - `publicKey`, `sans`, `sha256Thumbprint`, and `error` for an entry that does
    not decode.

  The leaf additionally carries `x5tS256Matches` / `x5tMatches` when those
  headers are present.

## Non-goals

- **Using the chain for anything.** jwtd never verifies a signature with a key
  the token carries, because anyone can embed their own certificate.
  Signatures still need `--key`/`--verify-key`.
- **Validating the chain.** There is no trust store, no signature checks
  between certificates, and no revocation checks. Showing "issued by the next
  certificate" would read as validation, so it is left out **(call)**. Verifying
  a chain against a root the user supplies would be a separate feature.
- **`x5u`.** It is a URL, and jwtd has no network code.

## Anti-goals

- **A malformed `x5c` must never fail the decode.** An entry that is not
  base64, or not a certificate, shows as `[n] not a certificate: <reason>`. An
  `x5c` that is not an array of strings gets a one-line note. Decoding never
  failed because of header content before, and must not start now.
  *Correction after review:* this holds for a JWS. go-jose validates `x5c`
  while parsing a JWE's protected header, and it already did before this
  feature, so a JWE with a malformed `x5c` is a parse error. The docs say so,
  and a test pins it.
- **Certificate text must never reach the terminal raw.** Subject, issuer,
  and SAN strings come from the token, so they go through `escapeTerminalText`.

## Approaches

1. **A new `certs.go` that summarizes `x5c` into plain structs (chosen).** The
   human and `--json` renderers both consume those structs, the same split as
   layers/renderers, so the two modes cannot disagree.
2. **Format inside the human renderer only.** `--json` would then need a second
   decoder. Rejected.

## Left to the builder

- The exact line layout of the human section, within the fields above.
- The file split (`certs.go`/`certs_test.go`) and the tests.
- Updating `README.md`, the site, `AGENTS.md` (file list and a `certs.go`
  section), and `docs/feature-ideas.md` (#12 status).
