# Native OpenSSH Public Keys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `--key id_*.pub` (Ed25519, RSA, ECDSA) verify JWS signatures natively.

**Architecture:** `parseKeyData` gains an SSH step after JWK/PEM/DER. It is backed by `golang.org/x/crypto/ssh` and returns the standard library public key, so the existing verification path and the `validMethodsForKey` allowlist apply unchanged.

**Tech Stack:** Go, `golang.org/x/crypto/ssh`.

**Spec:** `docs/superpowers/specs/2026-11-29-openssh-public-keys-design.md`

## Global Constraints

- Exactly one SSH key per input. More than one gives the final error `holds N SSH public keys; put the key the token was signed with in a file of its own`.
- Supported types are `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`, and `ssh-ed25519`. `ssh-dss`, `sk-*`, and `*-cert-v01@openssh.com` are rejected with final errors naming the type.
- OpenSSH private keys get the error `is an OpenSSH private key, which is not supported; pass the matching .pub public key`.
- No SSH input may ever load as `[]byte` (an HMAC secret).
- `flake.nix` `vendorHash` must match the new `go.sum` (the CI `nix` job reports it).

## Review Focus

1. **An HS256 token forged with a `.pub` file's bytes** must report `Signature: INVALID`, never VALID. The test goes in Task 2.
2. **An `authorized_keys` file with one valid key plus comment and blank lines** counts as one key; comments are not keys. The test goes in Task 1.
3. **RFC 4716 armor with a multi-line `Comment:` header using `\` continuation** must parse. The test goes in Task 1.
4. **An ECDSA key whose point is off-curve** must be rejected, not loaded. The test goes in Task 1.
5. **A base64-encoded SSH line passed inline** loads the same key as the file. The test goes in Task 1.

---

### Task 1: Parse SSH public keys

**Files:**
- Modify: `keys.go` (`parseKeyData`, `unsupportedKeyError`, `finalKeyError`), `go.mod`, `go.sum`
- Test: `keys_test.go` (replace `TestLoadKey_RejectsSSHPublicKeyFile` and `TestLoadKey_RejectsBase64EncodedSSHPublicKey`), `helpers_test.go` (SSH line helpers built with `ssh.NewPublicKey`/`ssh.MarshalAuthorizedKey`)

**Interfaces:**
- Produces:
  - `func parseSSHPublicKeys(data []byte) ([]ssh.PublicKey, error)`: every key found in the one-line, `authorized_keys`, or RFC 4716 forms.
  - `func sshCryptoKey(k ssh.PublicKey) (any, error)`: returns `*rsa.PublicKey`, `*ecdsa.PublicKey`, or `ed25519.PublicKey`, or a type-naming error.
  - `var errSSHKey` sentinel, wrapped by every SSH failure and recognized by `finalKeyError`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestLoadKey_SSHPublicKeys(t *testing.T)
// table: ed25519 line → ed25519.PublicKey; rsa line → *rsa.PublicKey;
// ecdsa p256/p384/p521 lines → *ecdsa.PublicKey with matching Curve;
// authorized_keys `command="/bin/true",no-pty <line>` plus "# comment" and blank lines → one key;
// RFC 4716 armor with `Comment: "a \` + "\n" + `b"` continuation → ed25519.PublicKey;
// base64.StdEncoding of an ed25519 line passed inline → ed25519.PublicKey.
// Every row also asserts the loaded value is not []byte.

func TestLoadKey_RejectsUnsupportedSSHKeys(t *testing.T)
// two keys in one file → err contains "holds 2 SSH public keys"
// ssh-dss key (ssh.NewPublicKey(*dsa.PublicKey)) → err contains "ssh-dss"
// sk-ssh-ed25519@openssh.com blob (type, 32-byte key, application "ssh:") → err contains "sk-ssh-ed25519@openssh.com"
// ed25519 certificate (ssh.Certificate signed by an ssh.Signer) → err contains "certificate"
// ecdsa-sha2-nistp256 blob with an off-curve point → err contains "SSH"
// truncated ssh-ed25519 blob → err contains "SSH"
// Every row: err != nil, and !strings.Contains(err.Error(), "hmac:").

func TestLoadKey_OpenSSHPrivateKeyHint(t *testing.T)
// ssh.MarshalPrivateKey(ed25519 private) PEM → err contains "is an OpenSSH private key" and not "hmac:"
```

- [ ] **Step 2: Run them to see them fail.** Run `go test -run 'TestLoadKey_(SSHPublicKeys|RejectsUnsupportedSSHKeys|OpenSSHPrivateKeyHint)' ./...`. Expected: FAIL. The loader still rejects every SSH key, and the private key gets the `hmac:` hint.
- [ ] **Step 3: Implement.** Run `go get golang.org/x/crypto@latest`. Write `parseSSHPublicKeys`: RFC 4716 armor first (strip headers, including `\` continuations, join the base64, then `ssh.ParsePublicKey`), then loop `ssh.ParseAuthorizedKey(rest)` until it reports no key. `sshCryptoKey` rejects certificates (`*ssh.Certificate`) and the `sk-` and `ssh-dss` types by `Type()`, then uses `ssh.CryptoPublicKey`. In `parseKeyData`, after DER, parse SSH only when `isSSHPublicKey(data)` holds. Zero keys found means a malformed key: an `errSSHKey` error. More than one key gives the multi-key error. `unsupportedKeyError` checks for a PEM block of type `OPENSSH PRIVATE KEY` first.
- [ ] **Step 4: Run the tests to see them pass.** Same command. Expected: PASS.
- [ ] **Step 5: Run the full suite.** Run `go test -count=1 ./...`. A failure in a test that pinned the old rejection (the forged-HMAC test in `main_test.go`) gets its expectation moved to "loads, and the forgery is INVALID" in Task 2; ledger it.
- [ ] **Step 6: Commit** with `feat: parse openssh public keys natively`.

### Task 2: End-to-end verification and forgery

**Files:**
- Test: `main_test.go`

- [ ] **Step 1: Write the tests.**
  - `TestRun_VerifiesWithOpenSSHPublicKey`, table-driven over Ed25519, RSA, and ECDSA P-256: sign a token with the private key, write the `.pub` line, and run `--key file`. Expect `Signature: VALID` and err nil.
  - `TestVerifySignature_RejectsForgedHMACFromSSHPublicKey`: an HS256 token signed with the `.pub` file's bytes gives `errors.Is(err, errInvalidSignature)` and never VALID.
- [ ] **Step 2: Run them.** Run `go test -run 'TestRun_VerifiesWithOpenSSHPublicKey|TestVerifySignature_RejectsForgedHMACFromSSHPublicKey' ./...`. Expected: PASS. They pin Task 1's behaviour end to end; mutation-check by making `sshCryptoKey` return `[]byte`, and the forgery test must fail.
- [ ] **Step 3: Commit** with `test: verify tokens against openssh public keys end to end`.

### Task 3: Docs and Nix hash

**Files:**
- Modify: `README.md` (key formats list and the SSH paragraph), `site/index.html` (key formats list and the "Can I use an SSH public key?" FAQ), `site_test.go`, `AGENTS.md` (the `keys.go` section and the Dependencies table), `docs/feature-ideas.md` (#8 status), `flake.nix` (`vendorHash`)

- [ ] **Step 1: Pin the site copy.** Add `"ssh faq native": "OpenSSH public keys work directly"` to `TestWebsiteCopyContract`, run it, and expect FAIL. Remove any pinned strings that promise the old rejection.
- [ ] **Step 2: Write the docs.** Remove the `ssh-keygen -e -m PKCS8` conversion advice and keep the one-key-per-file rule visible.
- [ ] **Step 3: Run the checks.** Run `go test -count=1 ./...` and `gofmt -l .`. Expected: PASS and no output.
- [ ] **Step 4: Commit and push the branch.** Read the `got:` hash from the CI `nix` job, set `vendorHash`, and commit `chore: update nix vendorHash for x/crypto`.
