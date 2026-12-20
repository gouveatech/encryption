<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Exception;

/** The envelope is truncated, oversized or not in the expected format. */
final class MalformedEnvelopeException extends EncryptionException
{
}
