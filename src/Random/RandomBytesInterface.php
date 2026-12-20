<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Random;

/** A source of cryptographically secure random bytes; injectable so tests can simulate failures. */
interface RandomBytesInterface
{
    /**
     * Return exactly the requested number of bytes. Cipher and EncryptionKey normalize source failures
     * and reject wrong-length output; they cannot verify the entropy of a custom source.
     *
     * @param positive-int $length
     */
    public function bytes(int $length): string;
}
