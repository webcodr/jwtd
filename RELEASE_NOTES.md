## Security fixes

These close cases where a check you asked for did not run, or a difference was not reported, and jwtd still exited `0`.

- **Empty flag values are rejected.** `--key`, `--aud`, `--iss`, `--sub`, `--alg`, and `--at` now fail when given an empty value, as `--verify-key` already did. Before, `jwtd --key "$KEY" --aud "$AUD" <token>` with unset variables silently skipped both checks. **This can break scripts that relied on an empty `--key` meaning "no key" or falling back to `JWTD_KEY`: leave the flag out instead.**
- **Keys passed by process substitution are read once.** With `--key <(curl ...)`, only the first signature of a multi-signature JWS was checked, and an invalid later one was skipped. `jwtd diff` and `--stream` failed on the second token. All of them now share one read.
- **One unsupported JWK Set entry no longer disables the whole set.** Entries with an unsupported key type are ignored unless the token's `kid` names one. jwtd also no longer suggests passing JSON as an `hmac:` secret, which for a published key set would have let anyone forge tokens.
- **`jwtd diff` reports a header parameter that moved out of the signed header.** Moving `kid` from the protected to the unprotected header of a JWS JSON token was reported as "No differences."
