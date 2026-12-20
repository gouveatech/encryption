<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Internal;

use GouveaTech\Encryption\Exception\EncryptionFailedException;

/** @internal OpenSSL AES-256-GCM with a 96-bit nonce and a 128-bit tag. */
final class Aes256Gcm implements AeadInterface
{
    public function encrypt(#[\SensitiveParameter] string $plaintext, string $aad, string $nonce, #[\SensitiveParameter] string $key): string
    {
        $tag = '';
        $cipher = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16);
        if ($cipher === false || strlen($tag) !== 16) {
            throw new EncryptionFailedException('Encryption failed.');
        }

        return $cipher . $tag;
    }

    public function decrypt(string $ciphertextAndTag, string $aad, string $nonce, #[\SensitiveParameter] string $key): ?string
    {
        if (strlen($ciphertextAndTag) < 16) {
            return null;
        }
        $tag = substr($ciphertextAndTag, -16);
        $cipher = substr($ciphertextAndTag, 0, -16);
        $plain = openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);

        return $plain === false ? null : $plain;
    }
}
