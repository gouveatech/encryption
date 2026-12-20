# Architecture

Independent library; the only runtime requirement is PHP and `ext-hash`. `ext-sodium` is needed for the primary algorithm and `ext-openssl` for the optional one. No Core dependency and no service provider: a `Cipher` is a plain object built from a `KeyProviderInterface`, so binding it in any container takes three lines (see `docs/INTEGRATION.md`).

```
Cipher ──uses──> KeyProviderInterface (Keyring | your KMS adapter)
  │                         └─> EncryptionKey (id, state, 32-byte material)
  ├─ EncryptionContext ── canonical bytes ──> HKDF info + AEAD associated data
  ├─ Algorithm (enum) ── Internal\XChaCha20Poly1305 | Internal\Aes256Gcm
  ├─ RandomBytesInterface (SystemRandom | test doubles)
  └─ Envelope (versioned binary / "gte1." text)
```

## Envelope format, version 1

```
"GTE" | version=1 | algorithm id | key id length | key id | nonce | ciphertext || 16-byte tag
```

Text form: `gte1.` + unpadded base64url of the binary form; decoding is canonical (re-encoding must give the same text). Algorithm ids: 1 = XChaCha20-Poly1305 (24-byte nonce), 2 = AES-256-GCM (12-byte nonce). The bytes up to and including the key id are the **header**.

## Per-message construction

1. Nonce: fresh random bytes of the algorithm's length; wrong length or an exception aborts.
2. Subkey: `HKDF-SHA256(master, info = "gouveatech/encryption/v1\0" | alg | len(keyId) | keyId | context)`, 32 bytes, no salt. A different tenant, purpose, key id or algorithm yields an unrelated key.
3. AEAD associated data: `"GT-ENC-AAD-v1\0" | header | context`. The header binds format version, algorithm and key id to the ciphertext, which blocks key-id swaps, relabelled algorithms and downgrades even when the same master material exists under two ids.
4. The subkey is wiped (`sodium_memzero`) after use.

Context canonical form is length-prefixed (`p|len|purpose`, `n` or `t|len|tenant`, `a|count|name,value…`, names sorted), so concatenation cannot make two different contexts collide.

## Decrypt order

Parse and bound-check the envelope → require the algorithm to be in the cipher's accepted set → ask the provider for the key named in the header (a provider that answers with another id is refused) → derive subkey → AEAD open → return plaintext only if the tag verified. Every authentication failure throws the same `DecryptionFailedException` message.

## Keys and rotation

`EncryptionKey` holds a 32-byte master key outside its own properties (in a `WeakMap`), so `var_dump`, `print_r`, `var_export`, `json_encode`, `(array)` and `serialize` never show it; it is not cloneable and is wiped on destruction. States: `Active` (exactly one per keyring), `DecryptOnly`, `Revoked` (tombstone, no material). `Keyring::rotate()` and `revoke()` return new keyrings. `Cipher::rotate()` is idempotent for an envelope that already uses the active key and the configured algorithm.

## Limits

Plaintext default 16 MiB (configurable up to 1 GiB), envelope size derived from it and checked before base64 decoding, at most 256 keys per keyring, 16 associated entries of 256 bytes.

## Concurrency

No static mutable state except the key-material `WeakMap` (per key object). A `Cipher` and `Keyring` are immutable and safe to share across Fibers, workers and requests. Tenant separation comes from the context passed on every call, not from state inside the object.
