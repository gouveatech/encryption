<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Contract;

use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\KeyId;

/**
 * Supplies keys to the cipher. Implement it to read keys from a KMS or secret store.
 * Implementations throw a GouveaTech\Encryption\Exception\EncryptionException subtype on failure and
 * must never put key material into a message.
 */
interface KeyProviderInterface
{
    /** The single key used to encrypt new data. Its state must be Active. */
    public function activeKey(): EncryptionKey;

    /**
     * The key that decrypts data written under the id.
     *
     * @throws \GouveaTech\Encryption\Exception\KeyNotFoundException when the id is unknown
     * @throws \GouveaTech\Encryption\Exception\KeyRevokedException when the id was withdrawn
     */
    public function keyFor(KeyId $id): EncryptionKey;
}
