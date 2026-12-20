<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

use GouveaTech\Encryption\Exception\InvalidKeyException;

/** A public, non-secret key identifier stored in the envelope (authenticated, never encrypted). */
final class KeyId
{
    public const MAX_LENGTH = 64;

    private function __construct(public readonly string $value)
    {
    }

    public static function fromString(string $value): self
    {
        if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/', $value) !== 1) {
            throw new InvalidKeyException('A key id must be 1 to 64 characters of letters, digits, dot, underscore or hyphen.');
        }

        return new self($value);
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }
}
