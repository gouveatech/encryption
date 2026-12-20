# GT-FRAMEWORK-010-REAUDIT-001 — Encryption v0.1.0 candidate

> **Retomada:** Independent review completed; four error and memory-handling defects were corrected and covered by regression tests. Local quality checks passed, and final CI passed 11/11 jobs. No tag, release or Packagist publication was created.
> **Functional SHA:** `b4514e733860c0bf0cd26979791ccb121e2da2ac`.
> **Decision:** **APPROVED FOR RELEASE**. No known, technically correctable defect remains in the audited scope.

## Scope and method

The review independently inspected the public contracts and the critical paths in `Cipher`, `Envelope`, `EncryptionContext`, `EncryptionKey`, `Keyring`, both AEAD adapters, the vectors and the adversarial tests. The approved implementation SHA was `a1899501fea16492b1bd495b58898068e1c9bc04`; the report-only commit after it was verified as documentation-only. No SaaS product or other package was changed.

Existing evidence was reused where the source remained unchanged: the original CI and vector tests. New tests were added only for concrete gaps found during this review.

## Findings and corrections

1. **Provider exceptions could expose arbitrary messages.** `Cipher` rethrew every `EncryptionException`, so a provider could include tokens or other sensitive data in a custom exception message or trace. Active-key failures now become a generic `KeyProviderException`; unknown and revoked key conditions keep their distinct types with fixed safe messages. Provider messages and previous exceptions are not retained.
2. **Rotation had an exceptional plaintext-cleanup gap.** `rotate()` decrypted before entering its `finally` block, then called `needsRotation()`. If active-key lookup failed, the recovered plaintext bypassed explicit wiping. All post-decryption branches now execute inside the cleanup `try/finally`.
3. **HKDF left an avoidable master-key copy.** The local copy returned by `EncryptionKey::material()` is now wiped in a `finally` block after derivation.
4. **Injected random-source failures were inconsistently exposed.** `Cipher` and `EncryptionKey::generate()` now normalize thrown source errors, reject wrong-length output with `RandomnessException`, and do not retain the source exception. Key generation also maps unusable returned key bytes to `RandomnessException` and wipes its local byte string where sodium permits.

`KeyProviderInterface` and `RandomBytesInterface` document the resulting contracts. `THREAT-MODEL.md` records what the library verifies and the remaining trust boundary for caller-supplied providers and random sources.

## Independent cryptographic review

- **AEAD:** XChaCha20-Poly1305 via libsodium remains the default (24-byte nonce, 16-byte tag). AES-256-GCM via OpenSSL remains optional and explicit (12-byte nonce, 16-byte tag). No primitive or algorithm selection was changed, and there is no fallback.
- **Key derivation and context:** HKDF-SHA256 info includes a versioned domain label, algorithm id, key-id length and value, and canonical context. The same context is also included in AEAD associated data. Purpose, tenant and associated values use a deterministic length-prefixed representation. The envelope header, including format version, algorithm and key id, is authenticated; the nonce is authenticated by the AEAD operation.
- **Envelope parsing:** the binary parser checks magic, version, algorithm, key-id length, minimum nonce/tag size and configured maximum. The text parser rejects padding, invalid alphabet and non-canonical base64url before returning an envelope. Algorithm acceptance is configuration-driven, so relabelling or downgrade does not select a fallback.
- **Tampering and vectors:** existing tests flip every byte with three masks for both configured algorithms, reject all truncations, exercise wrong nonce sizes without PHP warnings, and verify the IRTF CFRG XChaCha vector, McGrew–Viega AES-GCM test case 16 and a frozen format-v1 vector.
- **Keys and rotation:** master keys are exactly 32 bytes; generated keys use the system CSPRNG unless a source is injected. Length and a small degeneracy heuristic reject obvious bad input, but neither can prove entropy. Key ids are bound in HKDF info and the authenticated header. Rotation remains idempotent; applications must store updates with their own transaction or conditional-write strategy and keep the old key decrypt-only until migration completes.
- **AES-GCM invocation limit:** random 96-bit GCM nonces have a per-key invocation limit; because this design derives subkeys per context, operators should count messages for each master-key/context combination, rotate sooner rather than approach the limit, and prefer XChaCha where interoperability does not require GCM. See [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final).
- **Sensitive parameters:** `#[SensitiveParameter]` redacts marked arguments in traces on PHP 8.2 and later. It has no runtime redaction effect on PHP 8.1; configure `zend.exception_ignore_args=On` there where stack traces may be exposed. PHP strings and cryptographic calls can create copies, so wiping remains best-effort and does not protect a compromised process or memory dump. See the [PHP manual](https://www.php.net/manual/en/class.sensitiveparameter.php).
- **Isolation and boundaries:** the cipher has no tenant/request global state; context binding is explicit per call. Interleaved Fiber and separate-process tests remain in place. A custom source that returns repeated, correctly sized nonces cannot be detected by the library, and a provider can still leak through its own logging. Those integrations remain trusted components.

## Regression tests

New coverage exercises generic and library-typed hostile provider exceptions, fixed safe messages for not-found and revoked keys, a provider failure after rotation has decrypted data, hostile random-source exceptions, wrong-size output, and low-variety generated key bytes. Existing key-id, revoked-key, wrong-provider-id, tamper, malformed-input, rotation, Fiber and process tests remain in the suite.

Local Windows environment: PHP 8.5.13. Sodium was enabled for the test process through a temporary scan-dir ini under `%TEMP%`; no PHP installation configuration was edited.

| Check | Result |
|---|---|
| `composer validate --strict` | Passed |
| PHP lint | Passed, 35 files |
| PHPUnit | Passed, 48 tests and 638 assertions |
| PHPStan maximum, no baseline | Passed, no errors |
| Demo | Passed |
| Benchmark smoke (`composer benchmark -- 10`) | Passed; smoke-only sample, no performance claim |
| Local `composer audit --locked` | Could not reach Packagist through the configured proxy (`curl error 7`); no local audit result claimed |
| Code Audit `scan --changed` | 0 findings |
| Code Audit `git-meta` before push | 0 findings |
| Final GitHub Actions CI | [Run 50640864165](https://github.com/gouveatech/encryption/actions/runs/50640864165), 11/11 jobs green: PHP 8.1–8.5 on Ubuntu and Windows plus Code Audit/Git metadata. CI Composer audit passed. |

## Delivery

- Corrective commit pushed to `main`: `b4514e733860c0bf0cd26979791ccb121e2da2ac`.
- Commit and committer identity: `Angelo Gouvea <256850759+angelogouvea-lab@users.noreply.github.com>`.
- No tag or GitHub Release was created; the package was not published to Packagist.
- Residual limitations are the documented PHP memory-copy and PHP 8.1 trace behavior, inability to prove entropy for custom random sources, the GCM nonce budget, and the lack of streaming or storage transactions in this library. None is an unaddressed defect within the candidate's contract.
