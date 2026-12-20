<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Contract;

use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\Envelope;

interface DecryptorInterface
{
    /**
     * Returns plaintext only after the authentication tag verified the ciphertext, the envelope header
     * (version, algorithm, key id) and the context. Text input must use the Envelope text form.
     */
    public function decrypt(Envelope|string $envelope, EncryptionContext $context): string;
}
