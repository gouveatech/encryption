<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Random;

/** A source of cryptographically secure random bytes; injectable so tests can simulate failures. */
interface RandomBytesInterface
{
    /** @param positive-int $length */
    public function bytes(int $length): string;
}
