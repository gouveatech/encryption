<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Exception;

/** Authentication failed. The same message covers wrong key, wrong context and tampering on purpose. */
final class DecryptionFailedException extends EncryptionException
{
}
