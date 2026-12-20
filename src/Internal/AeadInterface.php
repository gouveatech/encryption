<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Internal;

/** @internal Thin wrappers over audited primitives. Nothing here implements cryptography. */
interface AeadInterface
{
    /** @return string ciphertext followed by the 16-byte tag */
    public function encrypt(#[\SensitiveParameter] string $plaintext, string $aad, string $nonce, #[\SensitiveParameter] string $key): string;

    /** @return string|null plaintext, or null when authentication fails */
    public function decrypt(string $ciphertextAndTag, string $aad, string $nonce, #[\SensitiveParameter] string $key): ?string;
}
