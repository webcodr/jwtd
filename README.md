# jwtd

A CLI tool that decodes and pretty-prints JSON Web Tokens (JWTs) and JSON Web Encryption (JWE) tokens with syntax-highlighted JSON output.

## Features

- Decode any JWT and display its header, payload, and signature
- Support RFC 7515 / RFC 7516 Flattened and General JSON Serialization for JWS (including multi-signature envelopes) and JWE (including multi-recipient envelopes and AAD), plus raw non-JSON JWS payloads
- Decode RFC 9901 SD-JWTs (`<issuer-jwt>~<disclosure>~...~<kb-jwt>`), verify `_sd` / `...` digest bindings recursively, reconstruct selectively disclosed claims, and check attached Key Binding JWTs (`sd_hash`, `typ: kb+jwt`, and holder `cnf.jwk` signature once the issuer signature is verified)
- Decode and decrypt JWE tokens with automatic format detection
- JWS signature verification with `--key` flag
- Signed-then-encrypted tokens (such as encrypted OIDC ID tokens): decrypt with `--key` and verify the inner signature with `--verify-key`
- Supports RSA, ECDSA, Ed25519, and HMAC signature algorithms
- Key loading from PEM/DER keys, X.509 certificates, JWK/JWK Sets, or base64-encoded input
- JWK Set key selection by the token's `kid` header, disambiguated by `use` (`sig`/`enc`) and `alg` (falls back to the first key when the token has no `kid`)
- Supports both private and public keys (private keys are auto-converted for verification)
- Invalid signatures produce a nonzero exit status when `--key`/`JWTD_KEY` is used
- Opt-in claim validation with `--verify-claims` (`exp`/`nbf`) plus `--aud`, `--iss`, `--sub`, `--leeway`, `--require-exp`, and `--at`, exiting nonzero when a check fails — independent of the signature check
- Algorithm pinning with `--alg` to require an exact JWS/JWE `alg` header
- Quiet mode (`-q`/`--quiet`) to suppress stdout and check status via exit code alone
- Section and claim extraction with `--header`, `--payload`, and `--claim <name>` for shell pipelines, printing nothing to stdout when a requested check fails
- Token diffing with `jwtd diff <tokenA> <tokenB>` to compare headers, claims (with human-readable timestamp deltas), nested tokens, and signatures, with `--all`, `--exit-code`, `--json`, and `--key`/`--verify-key` support
- Nested token detection: JWT-inside-JWE and JWE-inside-JWE are decoded recursively
- `JWTD_KEY` environment variable for default key configuration
- Syntax-highlighted JSON output with a consistent color scheme
- Machine-readable output with `--json` for scripting and piping into tools like `jq`
- Fully offline: jwtd makes no network requests, so a token never leaves your machine through it
- Embedded `x5c` certificate chains shown as subject, issuer, validity, key, SANs, and SHA-256 thumbprint, with `x5t#S256`/`x5t` checked against the leaf (display only, never used to verify)
- Automatic conversion of `iat`, `exp`, `nbf`, `auth_time`, and `updated_at` timestamps to human-readable RFC3339 dates (UTC by default, or `--local`/`--tz`), with `exp`/`nbf` annotated with the time remaining or elapsed (`expires in 14m`, `expired 2h ago`, `not yet valid, in 5m`)
- Accepts tokens as arguments, from stdin pipes, or via an interactive prompt, stripping optional `Authorization: Bearer ` prefixes and surrounding quotes
- Batch/stream mode (`--stream`) to decode newline-delimited tokens over stdin (emitting NDJSON with `--json`) or decode multiple tokens in a looping interactive session
- Colors auto-disable when output is not a TTY, or are controlled explicitly with `--color`
- Shell completions (bash, zsh, fish) shipped in the Homebrew formula and the `.deb`/`.rpm` packages

## Installation

### Install script (macOS and Linux)

```sh
curl -fsSL https://jwtd.sh/install.sh | sh
```

Downloads the release archive for the detected OS and architecture, verifies it against the release's `checksums.txt`, and installs the binary into `~/.local/bin` — no root privileges and no package manager required. When [Cosign](https://docs.sigstore.dev/) is installed, the keyless signature over `checksums.txt` is verified as well; without it the checksum verification still runs and a mismatch aborts the installation.

Pass options after `--`:

```sh
curl -fsSL https://jwtd.sh/install.sh | sh -s -- --version v5.3.0   # pin a release
curl -fsSL https://jwtd.sh/install.sh | sh -s -- --dir /usr/local/bin
```

`JWTD_VERSION` and `JWTD_INSTALL_DIR` set the same two values. Run the script with `--help` for the full list. The script is [`install.sh`](install.sh) in this repository; review it before piping it into a shell.

### Install script (Windows)

```powershell
irm https://jwtd.sh/install.ps1 | iex
```

The same contract as the Unix installer: the release zip for the detected architecture is verified against the release's `checksums.txt` — and against the keyless Cosign signature when `cosign` is on `PATH` — before anything is written. The binary is installed into `%LOCALAPPDATA%\Programs\jwtd`, which is added to your user `PATH`; no administrator privileges are required.

`Invoke-Expression` cannot forward arguments, so the options are environment variables:

```powershell
$env:JWTD_VERSION = 'v5.3.0'        # pin a release
$env:JWTD_INSTALL_DIR = 'C:\tools'  # install somewhere else
$env:JWTD_NO_MODIFY_PATH = '1'      # leave PATH alone
irm https://jwtd.sh/install.ps1 | iex
```

To pass parameters directly instead, create the script block explicitly:

```powershell
& ([scriptblock]::Create((irm https://jwtd.sh/install.ps1))) -Version v5.3.0 -NoModifyPath
```

The script is [`install.ps1`](install.ps1) in this repository; review it before piping it into a shell.

### Homebrew (macOS and Linux)

```sh
brew install webcodr/tap/jwtd
```

### Scoop (Windows)

```sh
scoop bucket add webcodr https://github.com/webcodr/scoop-bucket
scoop install jwtd
```

### AUR (Arch Linux)

Install the prebuilt-binary package from the [AUR](https://aur.archlinux.org/packages/jwtd-bin) with any AUR helper:

```sh
paru -S jwtd-bin
# or
yay -S jwtd-bin
```

The package installs the same signed release binary used by the other channels; its hashes are taken from the release's signed `checksums.txt`.

### Fedora (COPR)

Enable the COPR repository and install with `dnf`:

```sh
sudo dnf copr enable webcodr/jwtd
sudo dnf install jwtd
```

The COPR package repackages the same signed release binary used by the other channels, verified against the release's signed `checksums.txt`.

### Nix

The repository is a flake. Run jwtd without installing it:

```sh
nix run github:webcodr/jwtd -- <token>
```

Or install it into a profile:

```sh
nix profile install github:webcodr/jwtd
```

Flake builds compile from source and report the commit they were built from; tagged release binaries carry the semantic version.

### From source

Requires Go 1.26+.

```sh
go install github.com/webcodr/jwtd@latest
```

### From releases

Download a prebuilt binary from the [Releases](https://github.com/webcodr/jwtd/releases) page. Binaries are available for:

- Linux (amd64, arm64)
- macOS (amd64, arm64)
- Windows (amd64, arm64)

Linux users can also install a `.deb` or `.rpm` package, which places the binary at `/usr/bin/jwtd`:

```sh
sudo dpkg -i jwtd-linux-amd64.deb    # Debian, Ubuntu
sudo rpm -i jwtd-linux-amd64.rpm     # Fedora, RHEL, openSUSE
```

Each release also includes a `checksums.txt` with SHA-256 hashes for every archive and Linux package; verify a download with `sha256sum --check checksums.txt`.

`checksums.txt` is signed with [Cosign](https://docs.sigstore.dev/) keyless signing. To verify that the checksums really came from this project's release workflow, download `checksums.txt.sigstore.json` alongside it and run:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/webcodr/jwtd/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

Every `.tar.gz` archive also ships a [Syft](https://github.com/anchore/syft) SPDX SBOM named `<archive>.sbom.json`. Windows additionally ships a `.zip` archive (used by `install.ps1`) that wraps the same binary as the Windows `.tar.gz`.

## Usage

### Decode a JWT

Pass a token as an argument (an optional `Authorization: Bearer ` prefix and surrounding quotes are stripped automatically):

```sh
jwtd eyJhbGciOiJIUzI1NiIs...
jwtd "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..."
```

Pipe a token from stdin:

```sh
echo eyJhbGciOiJIUzI1NiIs... | jwtd
```

Or run without arguments for an interactive prompt:

```sh
jwtd
Enter JWT/JWE: _
```

### Decode a JWE

JWE tokens (5 dot-separated parts) are automatically detected. Without a key, the protected header and encrypted part metadata are displayed:

```sh
jwtd eyJhbGciOiJSU0EtT0FF...
```

### Decrypt a JWE

Provide a decryption key with `--key` or `-k`:

```sh
jwtd --key /path/to/private-key.pem eyJhbGciOiJSU0EtT0FF...
jwtd -k /path/to/key.jwk eyJhbGciOiJSU0EtT0FF...
```

### Verify a signed-then-encrypted token

A token that is signed by an issuer and then encrypted to you (an encrypted OIDC ID token, for example) needs two keys: your private key to decrypt it, and the issuer's public key to verify the inner signature. Pass the second one with `--verify-key` (or `JWTD_VERIFY_KEY`):

```sh
jwtd --key /path/to/private-key.pem --verify-key /path/to/issuer-public-key.pem eyJhbGciOiJSU0EtT0FF...
```

`--key` decrypts every JWE layer, and `--verify-key` verifies every JWS layer, at the top level or nested. Without `--verify-key`, `--key` is offered for verification too, which is right when one key serves every layer. When the issuer signed with a different key than the one that decrypts — the normal case for an encrypted ID token — offering the recipient key to the inner signature reports `Signature: INVALID` (or, if the key cannot be used for it at all, leaves the signature unchecked), and a note on stderr says to pass `--verify-key`. A `--verify-key` flag is never skipped: if it cannot be used on a nested signature, that is an error, and if the token holds no signature at all, the command fails instead of passing a check that never ran. An empty `--key` or `--verify-key` is rejected. A `JWTD_VERIFY_KEY` that meets no signature is standing configuration rather than a request about this token, so it only produces a note.

### Verify a JWT signature

Use the same `--key` flag to verify JWS signatures:

```sh
jwtd --key /path/to/public-key.pem eyJhbGciOiJSUzI1NiIs...
jwtd --alg EdDSA --key /path/to/public-key.pem eyJhbGciOiJFZERTQSIs...
```

An invalid signature prints `Signature: INVALID` and exits with a nonzero status. Claim validity, including expiry, is not part of this cryptographic signature check. Pass `--alg` to also require an exact `alg` header (for either JWT or JWE) and fail before verification/decryption if the token uses a different algorithm.

### Validate claims

By default, claim validity never affects the exit code — expiry is shown only as a display annotation. Opt in to enforcement with `--verify-claims`, which validates the temporal claims (`exp`, `nbf`) and exits nonzero when the token is expired or not yet valid:

```sh
jwtd --verify-claims eyJhbGciOiJIUzI1NiIs...
```

Add `--aud`, `--iss`, `--sub`, `--leeway`, and/or `--require-exp` to enforce additional constraints; each flag implies claim validation, so the temporal checks run too:

```sh
jwtd --aud my-api --iss https://issuer.example --sub user-123 --leeway 30s --require-exp eyJhbGciOiJIUzI1NiIs...
```

Use `--at` (RFC3339 or Unix seconds) to evaluate timestamps and claim validity at a specific instant, and `-q` / `--quiet` to suppress stdout when only the exit code is needed:

```sh
jwtd --at 2025-01-15T12:00:00Z --verify-claims eyJhbGciOiJIUzI1NiIs...
jwtd -q --key /path/to/public-key.pem --verify-claims eyJhbGciOiJIUzI1NiIs...
```

The result is printed as a `Claims: VALID` / `Claims: INVALID` section (with the reason), and reported as `claimsValid` under `--json`. Claim validation is independent of the signature: it runs with or without `--key`, and when both are used the command exits nonzero if either check fails. Without `--require-exp`, a token with no `exp` is not treated as expired. The clock matches the displayed `expired` / `not yet valid` annotations, with no leeway unless `--leeway` is given. For a JWE, the claims validated are the innermost claims set: the claims of a token nested inside it, or a decrypted plaintext that is a JSON object. If the claims cannot be reached — no `--key` to decrypt the JWE, a nested JWE that cannot be decrypted, or a plaintext that is not a JSON object — the result is `Claims: INVALID` with the reason, because a check that cannot run must not pass.

### Timestamp timezones

Human-readable timestamps (`iat`, `exp`, `nbf`, `auth_time`, `updated_at`) render in UTC by default. Pass `--local` for the system's local timezone or `--tz <IANA-zone>` for a specific zone (`--json` always keeps raw numeric timestamps):

```sh
jwtd --local eyJhbGciOiJIUzI1NiIs...
jwtd --tz America/New_York eyJhbGciOiJIUzI1NiIs...
```

### Key formats

The `--key` flag accepts:

- **PEM files**: RSA, EC, or Ed25519 keys (private or public), and X.509 certificates
- **DER files**: PKCS#1, PKCS#8, SEC 1, or PKIX encoded keys, and X.509 certificates
- **OpenSSH public keys**: `id_*.pub` files, `authorized_keys` lines, or RFC 4716 armor holding one Ed25519, RSA, or ECDSA key
- **JWK files**: Single JSON Web Key or JWK Set (the entry matching the token's `kid` is used, disambiguated by key type, `use`, and `alg`; the first matching key when the token has no `kid`). Entries of a set with a key type jwtd does not support are ignored, unless the token's `kid` names one, which is an error
- **Base64 strings**: Base64 or base64url encoded key material (PEM, DER, certificate, JWK, or an SSH public key, including the bare base64 field of a `.pub` line)
- **Symmetric key files**: `hmac:<file>` uses the file's bytes as a symmetric key
- **Literal secrets**: `raw:<secret>` uses the text after the prefix as a symmetric key verbatim

Key detection first honors the `raw:` and `hmac:` prefixes, then tries an existing file path, then standard base64 followed by base64url, each with or without padding. File contents and decoded inline data are parsed as JWK/JWK Set, then PEM, then DER keys or X.509 certificates, then SSH public keys. Base64-encoded key material is decoded the same way whether it arrives inline or in a text file. For signature verification, jwtd extracts the public key from X.509 certificates. For `hmac:` files, trailing newlines are trimmed only when the content is printable ASCII text (with tab, CR, and LF allowed); UTF-8/non-ASCII and other binary files remain byte-exact.

**Symmetric secrets must be explicit.** Key material that does not parse as PEM, DER, JWK, an X.509 certificate, or an SSH public key is an error, not a symmetric key. jwtd used to fall back to using such bytes as an HMAC secret, which made any unsupported key format forgeable: a public key is a published value, so anyone who knew its bytes could sign an HS256 token that verified against it. Pass symmetric secrets as `hmac:<file>` or `raw:<secret>` and the failure direction stays closed regardless of what format turns up.

SSH public keys work directly, with no conversion step:

```sh
jwtd --key ~/.ssh/id_ed25519.pub eyJhbGciOiJFZERTQSIs...
```

`ssh-ed25519` verifies EdDSA, `ssh-rsa` verifies RS*/PS*, and `ecdsa-sha2-nistp256`/`384`/`521` verify ES256/ES384/ES512. One-line keys, `authorized_keys` entries with options, and RFC 4716 armor are all read. A file must hold exactly one key: SSH keys carry no `kid` to choose by, so a file with several keys (an `authorized_keys` file, or `https://github.com/<user>.keys`) is an error: pass a file holding only the key the token was signed with. DSA, security-key (`sk-`), and certificate entries are rejected, since they cannot verify a JWS. An OpenSSH private key (`~/.ssh/id_ed25519`) is refused with a pointer to its `.pub` file for verification, or to `ssh-keygen -p -m PEM` on a copy for decrypting a JWE with an RSA or ECDSA key. Pass an SSH key as a file path (or base64): a raw `ssh-ed25519 AAAA…` line given inline is refused with a hint to pass the `.pub` file. An SSH key is always loaded as a public key, never as a symmetric secret, so an HS256 token forged with a `.pub` file's bytes reports `Signature: INVALID`.

Empty key material is rejected: the empty secret is known to everyone.

A flag that requests a check is rejected when its value is empty (`--key`, `--verify-key`, `--aud`, `--iss`, `--sub`, `--alg`, `--at`), so an unset shell variable in a script is an error instead of a check that silently never ran.

```sh
jwtd --key raw:my-hmac-secret eyJhbGciOiJIUzI1NiIs...
jwtd --key hmac:/path/to/secret.key eyJhbGciOiJIUzI1NiIs...
```

Inline key material is visible to other local users through the process list and lands in shell history. Prefer a key file or `JWTD_KEY` for anything sensitive.

### Keys from a provider (JWKS)

jwtd never makes network requests, so it cannot leak a token, and it does not fetch keys either. To verify against a provider's published JWK Set (Auth0, Okta, Cognito, Keycloak, Google, GitHub Actions, and so on), let `curl` download it and hand it to `--key` as a file. Only the key set is downloaded; the token is never sent anywhere.

```sh
# bash or zsh
jwtd --key <(curl -fsSL https://issuer.example/.well-known/jwks.json) eyJhbGciOiJSUzI1NiIs...

# fish
jwtd --key (curl -fsSL https://issuer.example/.well-known/jwks.json | psub) eyJhbGciOiJSUzI1NiIs...

# Resolve jwks_uri through OIDC discovery first (bash or zsh, needs jq)
jwtd --key <(curl -fsSL "$(curl -fsSL https://issuer.example/.well-known/openid-configuration | jq -r .jwks_uri)") eyJhbGciOiJSUzI1NiIs...
```

The JWK Set entry matching the token's `kid` is used, as with a local file. A piped key is read once and reused for every signature, for both sides of `jwtd diff`, and for every token of `--stream`. `--verify-key` takes the same form for a signed-then-encrypted token, and `JWTD_KEY=<(curl ...)` works too. On Windows, download the set to a file first: `curl.exe -fsSL https://issuer.example/.well-known/jwks.json -o jwks.json`, then pass `--key jwks.json`.

When a key argument is not an existing file, jwtd notes on stderr which reading it applied — literal secret or base64-decoded — so a value meant one way is never silently used another. Key files are the expected case and stay silent. The note goes to stderr, so piped stdout is unaffected.

### JWS / JWE JSON Serialization & raw JWS payloads

Flattened and General JSON Serialization (RFC 7515 §7.2 / RFC 7516 §7.2) are detected automatically alongside compact tokens:

```sh
jwtd --key jwks.json < general-jws.json
jwtd --key recipient.pem --verify-key issuer.pem < multi-recipient-jwe.json
```

- **JWS JSON Serialization**: renders protected and unprotected headers (enforcing disjoint header parameter names), payloads (JSON objects with timestamp formatting, other JSON values, or raw non-JSON bytes), and every signature entry in General serialization. Each signature verifies independently against `--key`/`--verify-key` (exiting nonzero if any signature fails).
- **JWE JSON Serialization**: renders protected headers, shared unprotected headers, AAD, per-recipient headers and encrypted key sizes, and decrypts multi-recipient envelopes by trying each recipient's `kid`/`alg` with `DecryptMulti`.
- **Raw non-JSON JWS payloads**: compact JWS tokens carrying arbitrary non-JSON payloads (without `"typ": "JWT"`) decode, verify signatures, and extract via `--payload`, while failing closed on `--verify-claims` / `--claim`. Strict JWT validation still rejects malformed or trailing JSON objects and literal `null`/`[...]` payloads on compact JWTs.
- **JWS extensions are refused**: jwtd implements none, so a JWS whose header carries `crit` is rejected (RFC 7515 §4.1.11), as is an RFC 7797 unencoded payload (`"b64": false`), in every serialization.

### SD-JWT (Selective Disclosure JWT, RFC 9901)

Tilde-separated SD-JWTs (`<issuer-jwt>~<disclosure1>~...~` or `<issuer-jwt>~...~<kb-jwt>`) are detected automatically:

```sh
jwtd 'eyJhbGciOiJFUzI1NiIs...~WyJzYWx0IiwiZ2l2ZW5fbmFtZSIsIkphbmUiXQ~'
jwtd --key issuer.pem 'eyJhbGciOiJFUzI1NiIs...~WyJzYWx0IiwiZ2l2ZW5fbmFtZSIsIkphbmUiXQ~eyJhbGciOiJFUzI1NiIsInR5cCI6ImtiK2p3dCJ9...'
jwtd --key issuer.pem --claim given_name "$SD_JWT"
```

jwtd verifies every `_sd` and array `{"...": "<digest>"}` digest binding recursively (supporting `sha-256`, `sha-384`, and `sha-512` via `_sd_alg`, defaulting to `sha-256`), merges selectively disclosed claims into the displayed `Payload`, lists each disclosure in a `Disclosures` section, and notes how many undisclosed/decoy digests remain. Tampered, duplicated, conflicting, or unreferenced disclosures fail closed (`Disclosures: INVALID` and a nonzero exit status).

When a Key Binding JWT is attached, jwtd checks `typ: "kb+jwt"`, required claims (`iat`, `aud`, `nonce`), and `sd_hash`. Once the issuer-signed JWT's signature verifies `VALID` against `--key`/`--verify-key`, jwtd also verifies the KB-JWT signature against the issuer-authenticated asymmetric public key in `cnf.jwk`. Without a verified issuer signature, `cnf.jwk` is untrusted and the KB-JWT signature is never reported as `VALID`. Claim validation (`--verify-claims`, `--sub`, etc.), `--payload`/`--claim` extraction, `--json`, JWE nesting, and `jwtd diff` all operate over the reconstructed claims.

### Embedded certificates (x5c)

When a token's header carries an `x5c` certificate chain (Apple App Store notifications, Play Integrity attestations, and the FIDO metadata JWT do), jwtd prints a Certificates section after the header:

```
Certificates
  [0] leaf
    Subject:  CN=api.example.com,O=Demo
    Issuer:   CN=Demo Root CA
    Serial:   1a6e8f0382a481aec3030350cd10a8d20c1b75fd
    Valid:    2026-11-29T19:59:18Z to 2026-12-29T19:59:18Z (expires in 29d)
    Key:      RSA 2048
    SANs:     DNS:api.example.com
    SHA-256:  X9AKjLtw_WgXoGRJD6O2SToheu4dK_GpT4ZVoPH3YIQ
  [1] root
    ...
  x5t#S256: matches the leaf certificate
```

Validity uses the same clock and timezone as the claim timestamps, so `--at`, `--local`, and `--tz` apply. The SHA-256 thumbprint is in `x5t#S256` form, and the `x5t#S256`/`x5t` headers, when present, are checked against the leaf. In a JWS, an entry that is not a certificate is shown as such and never makes the decode fail. A JWE is stricter: its parser validates `x5c` while reading the protected header, so a JWE with a malformed `x5c` is rejected as a parse error. Under `--json` the chain appears as `certificates`.

**The chain is only displayed, never trusted.** Anyone can embed their own certificate in a token, so jwtd never verifies a signature with a key the token carries: signatures are checked only against `--key`/`--verify-key`. The chain is not validated against a trust store, and `x5u` URLs are never fetched.

### Machine-readable output

Use `--json` to emit a single JSON object instead of the colored sections, for scripting or piping into tools like `jq`:

```sh
jwtd --json eyJhbGciOiJIUzI1NiIs...
jwtd --json --key key.pem eyJhbGciOiJSUzI1NiIs... | jq .signatureValid
```

A JWT is emitted as `{ "header", "payload", "signature" }` (plus `"certificates"` when the header carries `x5c`), plus `"signatureValid"` when a key is provided and `"claimsValid"` when claim validation is requested. Timestamps stay as their raw numeric claim values (no RFC3339 conversion) so consumers can do their own date math, and numbers are preserved exactly. A JWE is emitted as `{ "protectedHeader", ... }` with either the encrypted part sizes (no key) or the decrypted payload (with a key). When the decrypted payload is itself a token, `"nested"` holds it in the same shape (with `"signatureValid"` when it was verified), and `"decryptedPayload"` keeps the compact string. `"claimsValid"` always sits on the top-level object. An invalid signature at any depth still prints the JSON and then exits nonzero.

A payload that is not valid UTF-8 is emitted as unpadded base64url and marked with `"payloadEncoding": "base64url"` (`"decryptedPayloadEncoding"` for a JWE, `"aadEncoding"` for AAD, `"encoding"` in `jwtd diff --json`). `--payload --json` prints the same base64url string and says so on stderr.

### Extract a section or claim

Use `--header`, `--payload`, or `--claim <name>` to print only that part of the token, for example to capture a claim in a shell variable without `jq`:

```sh
sub=$(jwtd --key /path/to/public-key.pem --claim sub eyJhbGciOiJSUzI1NiIs...)
jwtd --payload eyJhbGciOiJIUzI1NiIs...
```

A string claim prints bare (like `jq -r`, escaped for the terminal) and any other value as compact JSON. `--header` and `--payload` print formatted JSON. Under `--json` every value is JSON-encoded on one line. Timestamps stay as their raw numeric values. `--claim` takes a top-level claim name literally, so a name containing dots (such as a URI) is not read as a path. A missing claim is an error.

Every requested check still runs: `--key`, the claim flags, and `--alg`. **If a check fails, nothing is printed to stdout.** The failing verdict goes to stderr and the exit status is nonzero, so a script that captures the output never receives a value that failed a check it asked for. For a JWE, `--header` needs no key, while `--payload` and `--claim` need `--key` to decrypt. A key that is given is always used, so a wrong key fails `--header` too instead of printing a header it could not authenticate. For a token nested inside a JWE, `--payload` and `--claim` read the innermost token, and an invalid signature at any depth withholds the value.

### Diff two tokens

Compare two tokens semantically with `jwtd diff`:

```sh
jwtd diff "$OLD_TOKEN" "$NEW_TOKEN"
jwtd diff --all "$OLD_TOKEN" "$NEW_TOKEN"                  # include unchanged fields
jwtd diff --exit-code "$OLD_TOKEN" "$NEW_TOKEN"            # exit 1 when tokens differ
jwtd diff --json "$OLD_TOKEN" "$NEW_TOKEN"                 # machine-readable JSON diff
jwtd diff --key jwks.json "$OLD_TOKEN" "$NEW_TOKEN"        # decrypt JWEs and verify signatures
echo "$OLD_TOKEN" | jwtd diff - "$NEW_TOKEN"               # read one token from stdin
```

Header and payload objects are compared recursively, showing only added (`+`), removed (`-`), and changed (`~`) fields by default (`--all`/`-a` includes unchanged fields). Timestamp claims (`iat`, `exp`, `nbf`, `auth_time`, `updated_at`) render in UTC by default (or `--local`/`--tz`) with human-readable signed deltas such as `(+1h)` or `(-15m)`; `--json` keeps raw numeric values alongside `deltaSeconds`.

`--key` and `--verify-key` (and `JWTD_KEY`/`JWTD_VERIFY_KEY`) apply to both tokens, so JWK Sets verify tokens across `kid` rotations and encrypted/nested tokens are decrypted before diffing. Undecrypted JWEs with distinct ciphertexts are always reported as different rather than assumed equal. Like `git diff`, `jwtd diff` exits `0` on a valid diff unless `--exit-code` is passed (exiting `1` when tokens differ) or a signature check fails (exiting `1`). An SD-JWT whose disclosures or Key Binding JWT do not bind also exits `1`, is reported under `SD-JWT Binding`, and never compares equal; Key Binding JWTs are diffed like any other JWT.

### Batch / stream and looping interactive mode

Pass `--stream` to process multiple newline-delimited tokens from stdin (for example from logs or scripts), or to run a looping interactive session on a TTY:

```sh
cat tokens.txt | jwtd --stream
cat tokens.txt | jwtd --stream --json | jq -c '.payload.sub'            # NDJSON (one compact JSON object per line)
cat tokens.txt | jwtd --stream --key pub.pem --claim sub                # extract one claim per valid token
cat tokens.txt | jwtd --stream -q --key pub.pem --verify-claims         # check every token silently via exit status
jwtd --stream                                                           # looping interactive TTY prompt
```

In piped `--stream` mode, blank lines are skipped, optional `Authorization: Bearer ` prefixes and surrounding quotes are stripped per line, and each line is bounded by the same 16 MiB limit as single-token stdin (a longer line is reported and skipped). Human output separates decoded tokens with `---`; `--json` emits compact NDJSON. Processing continues past malformed lines or failed signature/claim checks (reporting line-numbered errors on stderr and withholding stdout on failed `--claim`/`--payload` extractions), and exits nonzero at EOF if any token failed. Without `--stream`, piped stdin keeps supporting wrapped multi-line tokens and pretty-printed JSON Serialization.

On an interactive TTY, `jwtd --stream` prompts in a loop until you submit an empty line, `exit`, `quit`, Ctrl+D, or Ctrl+C.

### Color

Colors auto-disable when stdout is not a TTY. Override this with `--color`:

```sh
jwtd --color=always eyJhbGciOiJIUzI1NiIs... | less -R   # force color through a pager
jwtd --color=never  eyJhbGciOiJIUzI1NiIs...             # disable color
```

`--color` accepts `auto` (the default), `always`, or `never`. `--json` output is always plain, regardless of `--color`.

### Environment variable

Set `JWTD_KEY` to provide a default key without using `--key` on every invocation:

```sh
export JWTD_KEY=/path/to/key.pem
jwtd eyJhbGciOiJSU0EtT0FF...
```

The `--key` flag always takes precedence over `JWTD_KEY`.

## Output

jwtd prints sections with colored, indented JSON:

| Element    | Color      |
|------------|------------|
| Keys       | Bold blue  |
| Strings    | Green      |
| Numbers    | Yellow     |
| Booleans   | Magenta    |
| Null       | Red        |
| Labels     | Bold cyan  |
| Signature  | Dim        |

## Development

### Build

```sh
go build -o jwtd .
```

A Nix development shell with Go and GoReleaser is available via the flake:

```sh
nix develop
```

### Test

```sh
go test -v ./...
```

### Release packaging

Releases are cross-compiled and archived with [GoReleaser](https://goreleaser.com/), pinned in `.mise.toml`. Validate the configuration and produce a local snapshot build without publishing anything:

```sh
mise install
goreleaser check
goreleaser release --snapshot --clean --skip=sign
```

Snapshot artifacts are written to the git-ignored `dist/` directory. `--skip=sign` is required locally because signing is keyless and needs a GitHub Actions OIDC identity; the release workflow exercises the signing path. Production releases remain a manually dispatched GitHub Actions workflow; GoReleaser only builds, packages, and signs — it never publishes GitHub releases or Homebrew metadata.

## License

[MIT](LICENSE)
