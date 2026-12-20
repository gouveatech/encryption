<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

use GouveaTech\Encryption\Exception\InvalidKeyException;
use GouveaTech\Encryption\Exception\RandomnessException;
use GouveaTech\Encryption\Random\RandomBytesInterface;
use GouveaTech\Encryption\Random\SystemRandom;
use LogicException;
use WeakMap;

/**
 * A 256-bit master key with an id and a state. The material never appears in debug output,
 * serialization, exports or exception messages.
 */
final class EncryptionKey
{
    public const LENGTH = 32;

    /**
     * Key material lives outside the object's own properties so var_export(), (array) casts and
     * reflection dumps of the key never contain it. Entries disappear with the key.
     *
     * @var WeakMap<EncryptionKey, string>|null
     */
    private static ?WeakMap $store = null;

    private function __construct(public readonly KeyId $id, public readonly KeyState $state, #[\SensitiveParameter] string $material)
    {
        self::store()[$this] = $material;
    }

    public function __destruct()
    {
        $store = self::store();
        if (isset($store[$this])) {
            $material = $store[$this];
            if (function_exists('sodium_memzero')) {
                sodium_memzero($material);
            }
            unset($store[$this]);
        }
    }

    /** @return WeakMap<EncryptionKey, string> */
    private static function store(): WeakMap
    {
        return self::$store ??= new WeakMap();
    }

    public static function active(KeyId $id, #[\SensitiveParameter] string $material): self
    {
        return new self($id, KeyState::Active, self::validated($material));
    }

    public static function decryptOnly(KeyId $id, #[\SensitiveParameter] string $material): self
    {
        return new self($id, KeyState::DecryptOnly, self::validated($material));
    }

    /** A tombstone: the id stays known so decryption reports a revoked key, but no material is kept. */
    public static function revoked(KeyId $id): self
    {
        return new self($id, KeyState::Revoked, '');
    }

    /** Generate a fresh active key from the system CSPRNG (or an injected source). */
    public static function generate(KeyId $id, ?RandomBytesInterface $random = null): self
    {
        try {
            $bytes = ($random ?? new SystemRandom())->bytes(self::LENGTH);
        } catch (\Throwable) {
            throw new RandomnessException('The random source failed.');
        }

        try {
            if (strlen($bytes) !== self::LENGTH) {
                throw new RandomnessException('The random source returned the wrong number of bytes.');
            }

            try {
                return self::active($id, $bytes);
            } catch (InvalidKeyException) {
                throw new RandomnessException('The random source returned unusable key material.');
            }
        } finally {
            self::wipe($bytes);
        }
    }

    /** Decode standard or URL-safe base64 (padded or not) into an active key. */
    public static function fromBase64(KeyId $id, #[\SensitiveParameter] string $encoded): self
    {
        return self::active($id, self::decodeBase64($encoded));
    }

    public function withState(KeyState $state): self
    {
        if ($state === KeyState::Revoked) {
            return self::revoked($this->id);
        }
        if ($this->state === KeyState::Revoked) {
            throw new InvalidKeyException('A revoked key has no material and cannot be restored.');
        }

        return new self($this->id, $state, $this->material());
    }

    /** @internal Used by the cipher only. */
    public function material(): string
    {
        if ($this->state === KeyState::Revoked) {
            throw new InvalidKeyException('A revoked key has no material.');
        }

        return self::store()[$this];
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['id' => $this->id->value, 'state' => $this->state->value, 'material' => '[REDACTED]'];
    }

    public function __serialize(): array
    {
        throw new LogicException('An encryption key cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new LogicException('An encryption key cannot be unserialized.');
    }

    /** Keys are not cloned: a copy would duplicate the secret. Use withState() for a different state. */
    private function __clone()
    {
    }

    private static function validated(#[\SensitiveParameter] string $material): string
    {
        if (strlen($material) !== self::LENGTH) {
            throw new InvalidKeyException('An encryption key must be exactly 32 bytes.');
        }
        if (strlen(count_chars($material, 3)) < 4) {
            throw new InvalidKeyException('The key material has too little variety to be a random key.');
        }

        return $material;
    }

    private static function decodeBase64(#[\SensitiveParameter] string $encoded): string
    {
        $normalized = strtr(rtrim($encoded, '='), '-_', '+/');
        $decoded = base64_decode($normalized, true);
        if ($decoded === false) {
            throw new InvalidKeyException('The key is not valid base64.');
        }

        return $decoded;
    }

    private static function wipe(?string &$secret): void
    {
        if (function_exists('sodium_memzero')) {
            sodium_memzero($secret);
        }
    }
}
