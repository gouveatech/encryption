# Security policy

## Reporting

Report vulnerabilities privately through GitHub security advisories for `gouveatech/encryption` (https://github.com/gouveatech/encryption/security/policy). Do not open public issues for security problems and do not attach real keys or data. Reports are acknowledged and handled before release of any fix.

## Supported versions

Only the latest release line receives fixes. `v0.1.0` is a candidate until the independent audit approves it.

## Design commitments

- Only libsodium XChaCha20-Poly1305 and OpenSSL AES-256-GCM, both AEAD. No ECB/CBC, no unauthenticated mode, no custom cipher.
- No silent fallback: an unavailable algorithm raises `UnsupportedAlgorithmException`.
- Plaintext is returned only after the authentication tag verifies.
- Errors never include plaintext, key material or context values.
- The format version is part of every envelope; unknown versions and algorithms are rejected.

## Operational responsibilities (yours)

- Keep key material in a secret store; never in source control, logs, tickets or backups next to the data.
- Back up keys separately from encrypted data and test restores. A lost key makes its data unrecoverable.
- Rotate with the sequence: add new active key, deploy everywhere, re-encrypt, verify, only then revoke the old key. Re-encryption is not atomic across rows; keep the old key decrypt-only until every row is migrated.
- Use `AES-256-GCM` only when interoperability requires it: with 96-bit random nonces keep each key and context below about 2^32 messages. Prefer the default.
- Encryption is not access control. Authorize before you decrypt.

## Out of scope

A compromised PHP process, memory disclosure, swap/core dumps, malicious dependencies, side channels in the host, and a malicious `KeyProviderInterface` or `RandomBytesInterface` that you supply.
