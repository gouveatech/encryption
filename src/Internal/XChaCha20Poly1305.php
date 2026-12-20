<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Internal;

use GouveaTech\Encryption\Exception\EncryptionFailedException;

/** @internal libsodium XChaCha20-Poly1305 (IETF construction). */
final class XChaCha20Poly1305 implements AeadInterface
{
    public function encrypt(#[\SensitiveParameter] string $plaintext, string $aad, string $nonce, #[\SensitiveParameter] string $key): string
    {
        try {
            return sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $aad, $nonce, $key);
        } catch (\Throwable) {
            throw new EncryptionFailedException('Encryption failed.');
        }
    }

    public function decrypt(string $ciphertextAndTag, string $aad, string $nonce, #[\SensitiveParameter] string $key): ?string
    {
        try {
            $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertextAndTag, $aad, $nonce, $key);
        } catch (\Throwable) {
            return null;
        }

        return $plain === false ? null : $plain;
    }
}
