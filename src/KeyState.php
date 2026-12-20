<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

enum KeyState: string
{
    /** Encrypts new data and decrypts existing data. Exactly one key is active in a keyring. */
    case Active = 'active';

    /** Rotated out: decrypts existing data, never encrypts. */
    case DecryptOnly = 'decrypt-only';

    /** Withdrawn: carries no material and is refused for every operation. */
    case Revoked = 'revoked';
}
