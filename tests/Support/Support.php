<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Tests\Support;

use GouveaTech\Encryption\Contract\KeyProviderInterface;
use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\Exception\EncryptionFailedException;
use GouveaTech\Encryption\Exception\KeyNotFoundException;
use GouveaTech\Encryption\Exception\KeyRevokedException;
use GouveaTech\Encryption\Exception\RandomnessException;
use GouveaTech\Encryption\KeyId;
use GouveaTech\Encryption\Random\RandomBytesInterface;

/** Synthetic key material derived from a label; never a real secret. */
final class Keys
{
    public static function material(string $label): string
    {
        return hash('sha256', 'synthetic-test-key:' . $label, true);
    }

    public static function active(string $id, string $label = ''): EncryptionKey
    {
        return EncryptionKey::active(KeyId::fromString($id), self::material($label === '' ? $id : $label));
    }

    public static function decryptOnly(string $id, string $label = ''): EncryptionKey
    {
        return EncryptionKey::decryptOnly(KeyId::fromString($id), self::material($label === '' ? $id : $label));
    }
}

final class FailingRandom implements RandomBytesInterface
{
    public function bytes(int $length): string
    {
        throw new RandomnessException('simulated entropy failure');
    }
}

final class ShortRandom implements RandomBytesInterface
{
    public function bytes(int $length): string
    {
        return str_repeat("\x01", max(0, $length - 1));
    }
}

final class HostileRandom implements RandomBytesInterface
{
    public function bytes(int $length): string
    {
        throw new \RuntimeException('random service exposed tok_SECRET_VALUE');
    }
}

/** Returns the same bytes each time: models a broken source so tests can prove the damage is detectable. */
final class FixedRandom implements RandomBytesInterface
{
    public function __construct(private readonly string $byte = "\x07")
    {
    }

    public function bytes(int $length): string
    {
        return str_repeat($this->byte, $length);
    }
}

final class ThrowingProvider implements KeyProviderInterface
{
    public function activeKey(): EncryptionKey
    {
        throw new \RuntimeException('vault at 10.0.0.5 refused token tok_SECRET_VALUE');
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        throw new \RuntimeException('vault at 10.0.0.5 refused token tok_SECRET_VALUE');
    }
}

final class HostileEncryptionProvider implements KeyProviderInterface
{
    public function activeKey(): EncryptionKey
    {
        throw new EncryptionFailedException('provider exposed tok_SECRET_VALUE');
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        throw new EncryptionFailedException('provider exposed tok_SECRET_VALUE');
    }
}

final class RotationProvider implements KeyProviderInterface
{
    public function __construct(private readonly EncryptionKey $decryptKey)
    {
    }

    public function activeKey(): EncryptionKey
    {
        throw new EncryptionFailedException('PLAINTEXT-ROTATION-SECRET');
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        return $this->decryptKey;
    }
}

final class HostileTypedKeyProvider implements KeyProviderInterface
{
    public function __construct(
        private readonly EncryptionKey $active,
        private readonly bool $revoked,
    ) {
    }

    public function activeKey(): EncryptionKey
    {
        return $this->active;
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        if ($this->revoked) {
            throw new KeyRevokedException('provider exposed tok_SECRET_VALUE');
        }

        throw new KeyNotFoundException('provider exposed tok_SECRET_VALUE');
    }
}

/** A faulty provider that answers with a different key than the one asked for. */
final class WrongIdProvider implements KeyProviderInterface
{
    public function __construct(private readonly EncryptionKey $key)
    {
    }

    public function activeKey(): EncryptionKey
    {
        return $this->key;
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        return $this->key;
    }
}

final class DecryptOnlyActiveProvider implements KeyProviderInterface
{
    public function __construct(private readonly EncryptionKey $key)
    {
    }

    public function activeKey(): EncryptionKey
    {
        return $this->key;
    }

    public function keyFor(KeyId $id): EncryptionKey
    {
        return $this->key;
    }
}
