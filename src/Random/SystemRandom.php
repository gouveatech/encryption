<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Random;

use GouveaTech\Encryption\Exception\RandomnessException;
use Throwable;

final class SystemRandom implements RandomBytesInterface
{
    public function bytes(int $length): string
    {
        try {
            return random_bytes($length);
        } catch (Throwable) {
            throw new RandomnessException('The system random source failed.');
        }
    }
}
