<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Contract;

use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\KeyId;

/**
 * Supplies keys to the cipher. Implement it to read keys from a KMS or secret store.
 * Throw KeyNotFoundException or KeyRevokedException from keyFor() for those expected conditions.
 * Cipher preserves those typed distinctions with fixed safe messages. Other provider failures are
 * normalized to KeyProviderException without retaining their message or previous exception.
 * Implementations must still avoid putting key material in their own logs.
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
