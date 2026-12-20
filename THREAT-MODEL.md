# Threat model

**Assets:** plaintext, master keys, the binding between ciphertext and its tenant/purpose.
**Adversary:** can read and modify stored envelopes and databases (including other tenants' rows), replay or move rows, and submit malformed envelopes. Cannot read PHP process memory or the secret store.

| Threat | Control | Residual risk / your duty |
|---|---|---|
| Ciphertext, nonce, tag or header modification | AEAD tag covers ciphertext; header and context are associated data; tested by flipping every byte with three masks and truncating at every length | None for integrity; availability (a corrupted row fails) |
| Row moved to another tenant, purpose or record | Context is mixed into the derived key and the AAD; never stored | Pass the right context; include a record id in `associated` when rows must not be swappable inside one tenant |
| Key id swapped to another existing key | Key id is in the header (AAD) and the HKDF info | None |
| Algorithm confusion or downgrade | Accepted algorithms are configuration; the id is in AAD and HKDF info; unknown ids and versions are rejected | Enable AES-256-GCM only when needed |
| Nonce reuse | Random 192-bit (XChaCha) or 96-bit (GCM) nonces from `random_bytes`; failing or short source aborts | A broken OS CSPRNG or a custom `RandomBytesInterface` is not detectable (a test pins the damage). With GCM keep each key+context below ~2^32 messages |
| Oracle on failures | One message for wrong key, wrong context and tampering; sodium and OpenSSL verify in constant time | Unknown or revoked key ids are reported distinctly: a key id is not secret |
| Plaintext released before authentication | Plaintext is only produced after tag verification; there is no streaming API | Very large payloads must be chunked by the caller with per-chunk context (index, final flag) |
| Memory exhaustion by crafted input | Size limits are checked before base64 decoding and decryption | Tune `maxPlaintextBytes` for your workload |
| Secrets in errors, logs, dumps | Provider and random-source failures are normalized without retaining their exception messages or previous exceptions; `#[SensitiveParameter]` (PHP 8.2+) keeps marked arguments out of traces; key material is kept out of dumps and serialization | On PHP 8.1 stack traces can show arguments: set `zend.exception_ignore_args=On` in production; integrations must protect their own logs |
| Weak or malformed keys | Exactly 32 bytes; degenerate keys (all equal bytes, very low variety) are refused | Generate keys from a CSPRNG; the library cannot judge entropy of your source |
| Revoked or retired key still used | Decrypt-only keys never encrypt; revoked keys carry no material and are refused | Revoke only after all data was re-encrypted |
| Partial re-encryption | `rotate()` is idempotent and per-envelope | Migrate in batches, verify, keep the old key decrypt-only until finished; crash mid-batch leaves a mix that is still readable |
| Backup and key loss | Out of band | Back up keys separately from data and test restores; a lost key is unrecoverable data |
| Key disclosure through PHP internals | Material wiped after use where PHP allows | PHP strings can be copied by the engine; memory disclosure or a compromised process defeats any in-process crypto |
| Malicious key provider or random source | Provider answers are checked for id and state; thrown errors are normalized; wrong-length random output is rejected | A source that returns repeated, correctly sized nonces or a provider that supplies the wrong secret material remains trusted code; entropy cannot be verified |

## Not provided

Authorization, access control, database isolation, key storage, key distribution, streaming encryption, searchable or deterministic encryption, signatures, password hashing, or protection from a compromised host. Encryption is one layer; it does not replace authorizing a request or isolating tenants in storage.
