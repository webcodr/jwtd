## Security fixes

These close cases where a check you asked for did not run, or a difference was not reported, and jwtd still exited `0`.

- **Empty flag values are rejected.** `--key`, `--aud`, `--iss`, `--sub`, `--alg`, and `--at` now fail when given an empty value, as `--verify-key` already did. Before, `jwtd --key "$KEY" --aud "$AUD" <token>` with unset variables silently skipped both checks. **This can break scripts that relied on an empty `--key` meaning "no key" or falling back to `JWTD_KEY`: leave the flag out instead.**
- **Keys passed by process substitution are read once.** With `--key <(curl ...)`, only the first signature of a multi-signature JWS was checked, and an invalid later one was skipped. `jwtd diff` and `--stream` failed on the second token. All of them now share one read.
- **One unsupported JWK Set entry no longer disables the whole set.** Entries with an unsupported key type are ignored unless the token's `kid` names one. jwtd also no longer suggests passing JSON as an `hmac:` secret, which for a published key set would have let anyone forge tokens.
- **`jwtd diff` reports a header parameter that moved out of the signed header.** Moving `kid` from the protected to the unprotected header of a JWS JSON token was reported as "No differences." For a single-signature token with an unprotected header, header differences are now listed under `signatures[0]`, split into `protected` and `header`, in `--json` output too.

## Fixes

- A JWK Set that mixes key types no longer reports a valid signature as `INVALID`: keys whose type or curve cannot carry the token's `alg` are passed over.
- EC keys written by `openssl ecparam -genkey` load. jwtd no longer suggests passing an unreadable PEM file as an `hmac:` secret.
- `--json` emits payloads and AAD that are not valid UTF-8 as base64url, marked by `payloadEncoding`, `decryptedPayloadEncoding`, or `aadEncoding` (`encoding` in `jwtd diff --json`). Before, every invalid byte was replaced. Text payloads are unchanged.
- The interactive prompt is written to stderr, so `$(jwtd --claim sub)` captures only the claim.
- `--stream` reports a line over the 16 MiB limit and continues with the next one instead of dropping every token after it.
- Keys in padded base64url or unpadded standard base64 are accepted, and tokens and key files may start with a UTF-8 byte order mark.
- `install.sh` works with BusyBox `wget` (Alpine without curl).
- `install.ps1` works in Windows PowerShell 5.1 with cosign installed, and a failed upgrade restores the previous version.
