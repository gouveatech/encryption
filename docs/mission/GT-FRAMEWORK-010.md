# GT-FRAMEWORK-010 — gouveatech/encryption v0.1.0 candidate

> **Retomada:** Library, tests, benchmark, documentation and CI are implemented and pushed; CI 11/11 green on the functional SHA. No tag, release or Packagist publication.
> **Decisions:** XChaCha20-Poly1305 primary, AES-256-GCM optional and explicit (no fallback); per-context HKDF subkeys plus AAD binding; no Core provider (no real benefit); key material stored outside object properties.
> **Next:** independent audit by another agent; owner decides tag and publication.

## Scope

Independent AEAD library, PHP `>=8.1 <8.6`, MIT, PSR-4. Runtime requirement is only `ext-hash`; `ext-sodium` (primary) and `ext-openssl` (optional AES-256-GCM) are suggested and checked at construction. `gouveatech/security` was not touched. No product or SaaS code was touched.

## Architecture (details in ARCHITECTURE.md)

- Contracts: `EncryptorInterface`, `DecryptorInterface`, `KeyProviderInterface`, `RandomBytesInterface`; value types `KeyId`, `EncryptionKey` (+ `KeyState`), `Keyring`, `EncryptionContext`, `Envelope`, `Algorithm`; `Cipher` implements encrypt, decrypt, `needsRotation`, `rotate`.
- Envelope v1: `GTE | 1 | alg | keyIdLen | keyId | nonce | ciphertext||tag`; text form `gte1.` + canonical unpadded base64url.
- Per message: random nonce; subkey = HKDF-SHA256(master, alg | keyId | context); AAD = label | header | context. Key id, algorithm and format version are therefore authenticated and bound into the key.
- Typed exceptions (`EncryptionException` base, 11 subtypes); one uniform message for every authentication failure.
- No Core provider: it would only wrap two container lines; shown in `docs/INTEGRATION.md`. No dependency on any GouveaTech package.

## Security requirements mapped

| Requirement | Implementation / proof |
|---|---|
| Unique nonces | Fresh `random_bytes` per message; 500 encryptions give 500 distinct nonces and texts; failing and short sources abort (`RandomnessException`); a constant source shows identical nonces (documents the damage of a broken source) |
| Authenticate before plaintext | Tag verified by the AEAD; `decrypt` returns only on success |
| Anti-tampering (ciphertext, AAD, metadata) | Every byte of an envelope flipped with three masks, for both algorithms, never yields plaintext; truncation at every length rejected; trailing byte rejected |
| Key id authenticated | Header in AAD and HKDF info; rewriting the id to another existing key, or renaming to an id with the same material, fails |
| Key size and origin | Exactly 32 bytes; degenerate keys refused; base64 and CSPRNG constructors; no env or file reader (documented) |
| Unknown algorithm, confusion, downgrade | Unknown ids and versions rejected; accepted set is configuration; relabelled algorithm byte fails; a cipher not configured for AES refuses AES envelopes |
| Malformed envelopes | Prefix, charset, canonical base64, magic, version, id length, truncation, wrong nonce length (hand-built envelopes) |
| Tenant and purpose separation | Context in key derivation and AAD: wrong purpose, tenant, missing tenant, associated value, missing or extra associated entry all fail with the same message; canonical encoding collision tests |
| Limits | Plaintext limit, envelope limit checked before base64 decoding, keyring and context caps |
| Rotation | Active / decrypt-only / revoked; old data readable, new data under the active key; `rotate()` idempotent; algorithm migration; revoked vs unknown are distinct errors; decrypt-only key never encrypts; provider answering with another id refused |
| Sensitive data in errors | Messages carry no plaintext, key or context values (asserted for five failure paths, trace too on PHP 8.2+); `#[SensitiveParameter]` on secret parameters; provider exception messages are not propagated |
| Memory hygiene | Subkeys and recovered plaintext copies wiped with `sodium_memzero`; key material kept in a `WeakMap`, not in dumps, `var_export`, `json_encode`, array casts or serialization; keys not cloneable |

Documented but not provided: protection from a compromised PHP process or memory, authorization, database isolation, external secret management, streaming, key storage. Backup, key-loss and partial re-encryption risks are in SECURITY.md and THREAT-MODEL.md.

## Tests

46 tests, 617 assertions (local), PHPUnit 10.5. Includes: official vectors (XChaCha20-Poly1305 from draft-irtf-cfrg-xchacha, AES-256-GCM McGrew–Viega test case 16), a golden envelope that freezes format v1, round trips for empty, all 256 byte values, Unicode and 3 MiB payloads, interleaved Fibers (three tenants), and two independent PHP processes encrypting and decrypting each other's envelopes. Test keys are synthetic, derived from labels.

## Verification

| Check | Result |
|---|---|
| `composer validate --strict`, PHP lint (35 files), `composer audit --locked` | Passed |
| PHPUnit | 46 tests, 617 assertions, 0 failures |
| PHPStan level max, no baseline, no ignores | No errors |
| Demo (`examples/demo.php`) | Passed |
| Code Audit (`scan . --fail-on low`, `scan --changed`) and git-meta | 0 findings |
| CI run `50633572324` on `a189950` | 11 / 11 jobs green: PHP 8.1–8.5 × Ubuntu and Windows plus Code Audit and git metadata |

## Benchmark

`composer benchmark -- 3000`, Windows 11, PHP 8.5.13: XChaCha20-Poly1305 encrypts 64 B in 12.7 µs, 4 KiB in 20.3 µs, 1 MiB in 2.25 ms, 8 MiB in 17.1 ms; AES-256-GCM 18.5 µs, 21.8 µs, 1.29 ms, 10.5 ms; rotating a 4 KiB envelope about 40–43 µs. Full table in `docs/API.md`. A single-machine sample; no comparison with other libraries is claimed.

## Environment note

The workstation's PHP has no `ext-sodium` enabled by default. Local runs used a scan-dir ini (`extension=sodium`) for the process only; no system configuration was modified. CI enables `sodium, openssl` explicitly.

## Limitations (real)

- Local runs cover PHP 8.5 only; PHP 8.1–8.4 are proven by CI only.
- On PHP 8.1 `#[SensitiveParameter]` has no effect, so traces may show arguments unless `zend.exception_ignore_args` is on.
- AES-256-GCM has the 96-bit random nonce bound (about 2^32 messages per key and context); XChaCha20 does not.
- There is no streaming or chunked API; very large data must be chunked by the caller.
- PHP can copy strings internally; wiping is best effort.
- Unknown and revoked key ids are distinguishable from authentication failures (key ids are public).

## Commits

- `a189950` — library, tests, benchmark, docs, CI (functional SHA, CI 11/11).
- The documentation-only commit with this report follows it.
