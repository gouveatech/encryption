<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Contract;

use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\Envelope;

interface EncryptorInterface
{
    public function encrypt(#[\SensitiveParameter] string $plaintext, EncryptionContext $context): Envelope;
}
