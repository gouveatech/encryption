# GouveaTech Encryption

Authenticated symmetric encryption (AEAD) for PHP 8.1–8.5 with **versioned envelopes**, **authenticated context** (tenant, purpose, extra data) and **key rotation**. Source-available; see [LICENSE](LICENSE). It wraps audited primitives (libsodium, OpenSSL); it implements no cryptography of its own.

```
composer require gouveatech/encryption:^0.2.0
```

Requires `ext-sodium` for the primary algorithm. `ext-openssl` is needed only for the optional AES-256-GCM. There is no fallback to any weaker algorithm: if the configured algorithm is unavailable the constructor throws.

## Quick start

```php
use GouveaTech\Encryption\{Cipher, EncryptionContext, EncryptionKey, KeyId, Keyring};

// Load key bytes from your secret store; generate() is for development and tests.
$ring   = new Keyring(EncryptionKey::fromBase64(KeyId::fromString('2026-q1'), $base64KeyFromSecretStore));
$cipher = new Cipher($ring);

$context  = EncryptionContext::for('oauth-refresh-token', 'tenant-acme', ['account' => '42']);
$stored   = $cipher->encrypt($token, $context)->toString();   // "gte1.…", safe for a text column
$token    = $cipher->decrypt($stored, $context);              // throws unless key, tenant, purpose and data all match
```

Rotation:

```php
$ring   = $ring->rotate(EncryptionKey::fromBase64(KeyId::fromString('2026-q4'), $newKey)); // old key becomes decrypt-only
$cipher = new Cipher($ring);
if ($cipher->needsRotation($stored)) {
    $stored = $cipher->rotate($stored, $context)->toString(); // store the result before discarding the old value
}
```

## What it gives you

| Property | How |
|---|---|
| Confidentiality and integrity | XChaCha20-Poly1305 (primary) or AES-256-GCM (optional, explicit), 128-bit tags |
| Unique nonces | Fresh random nonce per message from an injectable CSPRNG; a failing or short source aborts encryption |
| Plaintext only after authentication | Tag verified before any plaintext is returned |
| Tamper-evident metadata | Envelope header (format version, algorithm, key id) and the context are authenticated |
| Tenant and purpose separation | Context feeds both HKDF-SHA256 key derivation and the AEAD associated data; it is never stored |
| No algorithm confusion or downgrade | Algorithms accepted for decryption are configured, not read from the data; id is bound into key and AAD |
| Rotation | One active key, decrypt-only old keys, revoked tombstones, idempotent `rotate()` |
| Safe failures | Typed exceptions; one uniform message for wrong key, context or tampering; no plaintext, keys or context values in messages |
| Limits | Plaintext (default 16 MiB) and envelope size are checked before work is done |

## What it does not do

Encryption does not replace **authorization**, **database isolation** or **external secret management**. It cannot protect against a compromised PHP process or its memory, a stolen key, or a key lost without backup (data is then unrecoverable). See [THREAT-MODEL.md](THREAT-MODEL.md) and [SECURITY.md](SECURITY.md).

## Documentation

[ARCHITECTURE.md](ARCHITECTURE.md) · [THREAT-MODEL.md](THREAT-MODEL.md) · [SECURITY.md](SECURITY.md) · [docs/API.md](docs/API.md) · [docs/INTEGRATION.md](docs/INTEGRATION.md) · [docs/AI.md](docs/AI.md) · [CHANGELOG.md](CHANGELOG.md)

## Checks

`composer check` runs metadata validation, lint, PHPUnit, PHPStan (maximum level, no baseline), `composer audit` and the demo. `composer benchmark -- 2000` prints reproducible timings (see `docs/API.md`). Run with `ext-sodium` enabled; tests that need OpenSSL AES-256-GCM skip when it is missing.

## License

Version `0.2.0` is source-available under the MIT License, Commons Clause 1.0 and GouveaTech Commercial Integration and Attribution Addendum 1.0. It permits free use, study, modification, redistribution and integration into commercial software and paid SaaS products with substantial independent functionality, including where Encryption contributes substantially to product value. Selling or hosting Encryption itself, or a substantially equivalent renamed or mechanically modified package, remains restricted. Preserve original notices and identify authorship accurately. The published `v0.1.0` release remains under its original MIT terms. This is not an OSI-approved Open Source license. See [`LICENSE`](LICENSE).
