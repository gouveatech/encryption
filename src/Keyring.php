<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

use GouveaTech\Encryption\Contract\KeyProviderInterface;
use GouveaTech\Encryption\Exception\InvalidKeyException;
use GouveaTech\Encryption\Exception\KeyNotFoundException;
use GouveaTech\Encryption\Exception\KeyRevokedException;

/** An immutable keyring: exactly one active key, any number of decrypt-only and revoked ids. */
final class Keyring implements KeyProviderInterface
{
    public const MAX_KEYS = 256;

    /** @var array<string, EncryptionKey> */
    private array $keys = [];
    private EncryptionKey $active;

    public function __construct(EncryptionKey ...$keys)
    {
        if ($keys === [] || count($keys) > self::MAX_KEYS) {
            throw new InvalidKeyException('A keyring needs between 1 and 256 keys.');
        }
        $active = null;
        foreach ($keys as $key) {
            $id = $key->id->value;
            if (isset($this->keys[$id])) {
                throw new InvalidKeyException("Duplicate key id '{$id}' in the keyring.");
            }
            $this->keys[$id] = $key;
            if ($key->state === KeyState::Active) {
                if ($active !== null) {
                    throw new InvalidKeyException('A keyring must contain exactly one active key.');
                }
                $active = $key;
            }
        }
        if ($active === null) {
            throw new InvalidKeyException('A keyring must contain exactly one active key.');
        }
        $this->active = $active;
    }

    public function activeKey(): EncryptionKey
    {
        return $this->active;
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        $key = $this->keys[$id->value] ?? null;
        if ($key === null) {
            throw new KeyNotFoundException("No key '{$id->value}' is available.");
        }
        if ($key->state === KeyState::Revoked) {
            throw new KeyRevokedException("Key '{$id->value}' has been revoked.");
        }

        return $key;
    }

    /** Return a keyring where the given key becomes active and the previous active key is decrypt-only. */
    public function rotate(EncryptionKey $newActive): self
    {
        if ($newActive->state !== KeyState::Active) {
            throw new InvalidKeyException('The replacement key must be active.');
        }
        $keys = [];
        foreach ($this->keys as $key) {
            if ($key->id->equals($newActive->id)) {
                throw new InvalidKeyException("Key id '{$key->id->value}' is already in the keyring.");
            }
            $keys[] = $key->state === KeyState::Active ? $key->withState(KeyState::DecryptOnly) : $key;
        }
        $keys[] = $newActive;

        return new self(...$keys);
    }

    /** Return a keyring where the key is revoked. The active key cannot be revoked. */
    public function revoke(KeyId $id): self
    {
        if (!isset($this->keys[$id->value])) {
            throw new KeyNotFoundException("No key '{$id->value}' is available.");
        }
        if ($this->active->id->equals($id)) {
            throw new InvalidKeyException('The active key cannot be revoked; rotate first.');
        }
        $keys = [];
        foreach ($this->keys as $key) {
            $keys[] = $key->id->equals($id) ? $key->withState(KeyState::Revoked) : $key;
        }

        return new self(...$keys);
    }

    /** @return list<array{id: string, state: string}> metadata only */
    public function describe(): array
    {
        $out = [];
        foreach ($this->keys as $key) {
            $out[] = ['id' => $key->id->value, 'state' => $key->state->value];
        }

        return $out;
    }
}
