# Changelog

Keep a Changelog conventions.

## [Unreleased]

## [0.2.0] - 2026-12-27

- Apply the approved GouveaTech source-available license terms. The published `v0.1.0` release remains under MIT.
- Update the README Composer constraint to the source-available series.
- No PHP API or runtime requirements changed.

## [0.1.0] - 2026-12-20

First stable release.

### Added

- `Cipher`: XChaCha20-Poly1305 (ext-sodium) primary and optional AES-256-GCM (ext-openssl), HKDF-SHA256 per-context subkeys, versioned binary and `gte1.` text envelopes.
- `EncryptionContext` (purpose, tenant, associated data), `Keyring` with active, decrypt-only and revoked keys, `KeyProviderInterface`, rotation helpers `needsRotation()` and `rotate()`.
- Typed exceptions, injectable CSPRNG, `#[SensitiveParameter]` on secret parameters, key material kept out of dumps and serialization.
- Adversarial PHPUnit suite with official test vectors, a golden envelope, byte-flip and truncation sweeps, Fibers and cross-process tests; benchmark script; CI for PHP 8.1–8.5 on Ubuntu and Windows.
