<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

/** AEAD algorithms. The numeric value is part of the envelope format and never changes. */
enum Algorithm: int
{
    /** Primary algorithm: 256-bit key, 192-bit random nonce, 128-bit tag (ext-sodium). */
    case XChaCha20Poly1305 = 1;

    /** Optional interoperable algorithm: 256-bit key, 96-bit random nonce, 128-bit tag (ext-openssl). */
    case Aes256Gcm = 2;

    /** @return positive-int */
    public function nonceLength(): int
    {
        return match ($this) {
            self::XChaCha20Poly1305 => 24,
            self::Aes256Gcm => 12,
        };
    }

    public function tagLength(): int
    {
        return 16;
    }

    public function isAvailable(): bool
    {
        return match ($this) {
            self::XChaCha20Poly1305 => function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt'),
            self::Aes256Gcm => function_exists('openssl_encrypt') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true),
        };
    }

    public static function fromId(int $id): ?self
    {
        return self::tryFrom($id);
    }
}
