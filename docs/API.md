# API reference

Namespace `GouveaTech\Encryption`.

## Cipher

```php
new Cipher(
    KeyProviderInterface $keys,
    Algorithm $algorithm = Algorithm::XChaCha20Poly1305,
    ?array $acceptedAlgorithms = null,   // list<Algorithm>; default only $algorithm
    ?RandomBytesInterface $random = null,
    int $maxPlaintextBytes = 16 * 1024 * 1024,
);
encrypt(string $plaintext, EncryptionContext $context): Envelope
decrypt(Envelope|string $envelope, EncryptionContext $context): string
needsRotation(Envelope|string $envelope): bool
rotate(Envelope|string $envelope, EncryptionContext $context): Envelope
```

`decrypt()` takes an `Envelope` or its text form (`gte1.…`). For binary storage use `Envelope::fromBinary()`. The constructor throws `UnsupportedAlgorithmException` when an algorithm is not available; there is no fallback.

## EncryptionContext

`EncryptionContext::for(string $purpose, ?string $tenant = null, array $associated = [])`

- `purpose`: `[a-z0-9][a-z0-9._:-]{0,63}`; `tenant`: `[A-Za-z0-9._:-]{1,128}`; up to 16 `associated` entries (name `[a-z0-9_.-]{1,32}`, value up to 256 bytes).
- The same context must be supplied to decrypt. It is not stored in the envelope.

## Envelope

`toString()` (text `gte1.…`), `toBinary()`, `Envelope::fromString()`, `Envelope::fromBinary()`; read-only `algorithm`, `keyId`, `nonce`, `ciphertext`. Parsers reject truncated, oversized, non-canonical, unknown-version and unknown-algorithm input.

## Keys

- `KeyId::fromString()`: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
- `EncryptionKey::active|decryptOnly(KeyId, string $rawKey32)`, `::revoked(KeyId)`, `::fromBase64(KeyId, string)`, `::generate(KeyId, ?RandomBytesInterface)`, `withState()`.
- `Keyring(EncryptionKey ...$keys)`: exactly one active; `activeKey()`, `keyFor(KeyId)`, `rotate(EncryptionKey $new)`, `revoke(KeyId)`, `describe()` (ids and states only).
- `KeyProviderInterface` (`activeKey()`, `keyFor(KeyId)`): implement it to read from a KMS or secret store.

## Exceptions

All extend `EncryptionException` (a `RuntimeException`): `InvalidKeyException`, `KeyNotFoundException`, `KeyRevokedException`, `MalformedEnvelopeException`, `UnsupportedAlgorithmException`, `DecryptionFailedException`, `EncryptionFailedException`, `InvalidContextException`, `PayloadTooLargeException`, `RandomnessException`, `KeyProviderException`.

## Benchmark

`composer benchmark -- 2000` (fresh keys, 64 B / 4 KiB / 1 MiB / 8 MiB, rotation of a 4 KiB envelope; microseconds per operation, including HKDF, nonce and envelope handling). One sample on Windows 11, PHP 8.5.13, libsodium and OpenSSL as bundled; it is not a comparison with any other library.

| Algorithm | Size | Encrypt µs | Decrypt µs |
|---|---|---:|---:|
| XChaCha20-Poly1305 | 64 B | 12.7 | 10.7 |
| XChaCha20-Poly1305 | 4 KiB | 20.3 | 18.6 |
| XChaCha20-Poly1305 | 1 MiB | 2,251 | 2,289 |
| XChaCha20-Poly1305 | 8 MiB | 17,109 | 17,506 |
| AES-256-GCM | 64 B | 18.5 | 15.1 |
| AES-256-GCM | 4 KiB | 21.8 | 20.0 |
| AES-256-GCM | 1 MiB | 1,291 | 1,317 |
| AES-256-GCM | 8 MiB | 10,526 | 10,777 |

Rotation of a 4 KiB envelope (decrypt + encrypt): 40.1 µs (XChaCha20) and 43.1 µs (AES-GCM). Peak process memory for the 8 MiB case was about 46 MB because the input, the envelope and its text copy coexist.
