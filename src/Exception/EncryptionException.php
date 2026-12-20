<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Exception;

/** Base type of every error raised by this library. Messages never contain plaintext, key material or context values. */
class EncryptionException extends \RuntimeException
{
}
