# Native OpenSSH public keys

Feature idea #8 in `docs/feature-ideas.md`. Small change. The user picked
option A (one key per file) and handed the other calls to the builder; those
are marked **(call)**.

## Intent

`--key ~/.ssh/id_ed25519.pub` (and RSA/ECDSA `.pub` files) should verify JWS
signatures directly, without converting the key to PEM. Today the key is
detected and rejected with a conversion hint. That hint cannot help Ed25519
users at all, because `ssh-keygen -e -m PKCS8` does not export Ed25519.

## Goals

- **Parse the SSH public-key formats** that `isSSHPublicKey` already detects:
  - one-line OpenSSH (`id_*.pub`);
  - `authorized_keys` lines with options;
  - RFC 4716 armor (`---- BEGIN SSH2 PUBLIC KEY ----`, with header lines and
    `\` continuations).
- **Map each supported type onto the Go key types jwtd already verifies with**,
  so the `validMethodsForKey` allowlist applies unchanged:

  | SSH type | Go key type | JWS algorithms |
  |----------|-------------|----------------|
  | `ssh-rsa` | `*rsa.PublicKey` | RS*/PS* |
  | `ecdsa-sha2-nistp256` / `nistp384` / `nistp521` | `*ecdsa.PublicKey` | ES256 / ES384 / ES512 |
  | `ssh-ed25519` | `ed25519.PublicKey` | EdDSA |

## Non-goals

- **Several keys in one file** (option A). A file holding more than one key is
  the final error `<subject> holds N SSH public keys; put the key the token was
  signed with in a file of its own`.
- **Unsupported SSH types.** These are rejected with a final error naming the
  type and why:
  - `ssh-dss` (DSA has no JWS algorithm);
  - FIDO `sk-*` keys (they sign authenticator data, not the JWS signing input);
  - SSH certificates (`*-cert-v01@openssh.com`: pass the plain public key).
- **OpenSSH private keys** (`-----BEGIN OPENSSH PRIVATE KEY-----`) **(call)**.
  They are usually passphrase-protected, and jwtd has no prompt. They now get a
  targeted error, `is an OpenSSH private key, which is not supported; pass the
  matching .pub public key`. This replaces today's generic advice to pass the
  file as `hmac:`, which is wrong for a private key.
- **JWE decryption with SSH keys.** These are public keys, so the existing
  errors apply.

## Anti-goals

- An SSH key must never become an HMAC secret. Native parsing makes it a real
  public key, so an HS256 token forged with the `.pub` file's bytes still fails
  the key-type allowlist and reports `Signature: INVALID`.

## Approaches

1. **`golang.org/x/crypto/ssh` (chosen) (call).**
   - `ssh.ParseAuthorizedKey` handles the one-line and `authorized_keys` forms,
     options and comments included.
   - `ssh.ParsePublicKey` handles the RFC 4716 blob.
   - `ssh.CryptoPublicKey` yields the standard library key.
   - It is the maintained parser, and it already validates RSA exponents and
     ECDSA curve points.
   - Cost: a new direct dependency, so `flake.nix`'s `vendorHash` changes.
     There is no local nix; the CI `nix` job prints the new hash, per AGENTS.md.
2. **Hand-parse the SSH wire format.** No dependency, but jwtd would carry its
   own `mpint`/curve-point validation for key material, which is the
   error-prone part the library already gets right. Rejected.

## Behaviour

- **Where parsing happens.** `parseKeyData` tries SSH after JWK, PEM, and DER.
  SSH failures (several keys, unsupported type, malformed blob) are final
  errors, so they are never re-read as base64 or reported as an unsupported
  format with a symmetric-key hint.
- **No `kid` matching.** SSH keys carry no `kid`, so the token's `kid` is
  ignored, as it is for PEM.
- **Inline base64 of an SSH line loads too**, like any base64-encoded key
  material. This keeps the rule that the same bytes mean the same key inline or
  in a file.
- **`isSSHPublicKey` remains** as the detector that routes a parse failure to
  an SSH-specific error instead of the generic one.

## Left to the builder

- The function split in `keys.go`, and the test layout (`keys_test.go`, plus
  end-to-end tests in `main_test.go`).
- Updating:
  - the existing `TestLoadKey_RejectsSSHPublicKeyFile` /
    `TestLoadKey_RejectsBase64EncodedSSHPublicKey`, which pin the old
    rejection;
  - `README.md`, `site/index.html` (key formats and the SSH FAQ), `AGENTS.md`
    (the `keys.go` section and the dependency table), and
    `docs/feature-ideas.md` (#8 status).
