## OpenSSH keys and embedded certificates

This release lets you verify tokens directly against OpenSSH public keys and shows the `x5c` certificate chains that tokens carry in their headers.

## What's new

**Native OpenSSH public keys.** `--key ~/.ssh/id_ed25519.pub` now verifies directly, with no conversion step. Ed25519 users could not convert before at all, because `ssh-keygen -e -m PKCS8` does not export Ed25519.

- **Formats:** one-line `.pub` files, `authorized_keys` entries with options, RFC 4716 armor, and the bare base64 key blob.
- **Algorithms:** `ssh-ed25519` verifies EdDSA, `ssh-rsa` verifies RS*/PS*, and `ecdsa-sha2-nistp256/384/521` verify ES256/384/512.
- **One key per file.** SSH keys carry no `kid`, so a file holding several keys is an error rather than a guess.
- **Rejected types:** DSA, `sk-` security keys, and certificates are rejected with a reason. An OpenSSH private key now points you to its `.pub` file (or to `ssh-keygen -p -m PEM` for decrypting a JWE), instead of suggesting `hmac:`.
- **Never an HMAC secret.** SSH keys always load as public keys, so an HS256 token forged with a `.pub` file's bytes reports `Signature: INVALID`.

**Embedded `x5c` certificate chains.** When a token's header carries an `x5c` chain (Apple App Store notifications, Play Integrity attestations, and the FIDO metadata JWT do), a Certificates section follows the header.

- **Fields:** subject, issuer, serial, validity (on the `--at`/`--tz` clock), key, SANs, and the SHA-256 thumbprint in `x5t#S256` form.
- **Thumbprint headers:** `x5t#S256` and `x5t` are checked against the leaf.
- **`--json`:** the chain appears as `certificates`.
- **Display only.** The chain is never used to verify a signature, since anyone can embed their own certificate, and it is not validated against a trust store. Certificate text is escaped, so a crafted certificate cannot inject terminal sequences or fake lines.

**No network code.** jwtd will not fetch remote keys. To verify against a provider's published JWK Set, pipe it in with `curl`: `jwtd --key <(curl -fsSL https://issuer.example/.well-known/jwks.json) "$TOKEN"`. The README and website show the bash, zsh, fish, and OIDC-discovery forms.

## Behaviour changes

- SSH public key files passed to `--key`, which were rejected before, now load and verify.
- Human output for a token with `x5c` gains a Certificates section, and its `--json` gains `certificates`. Tokens without `x5c` produce exactly the same output as before.
