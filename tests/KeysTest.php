<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Tests;

use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\Exception\InvalidKeyException;
use GouveaTech\Encryption\Exception\KeyNotFoundException;
use GouveaTech\Encryption\Exception\KeyRevokedException;
use GouveaTech\Encryption\Exception\RandomnessException;
use GouveaTech\Encryption\KeyId;
use GouveaTech\Encryption\Keyring;
use GouveaTech\Encryption\KeyState;
use GouveaTech\Encryption\Tests\Support\FailingRandom;
use GouveaTech\Encryption\Tests\Support\FixedRandom;
use GouveaTech\Encryption\Tests\Support\HostileRandom;
use GouveaTech\Encryption\Tests\Support\Keys;
use GouveaTech\Encryption\Tests\Support\ShortRandom;
use PHPUnit\Framework\TestCase;

final class KeysTest extends TestCase
{
    public function testKeyIdsAcceptOnlySafeIdentifiers(): void
    {
        foreach (['k1', '2026-q4', 'tenant.acme_v2', str_repeat('a', 64)] as $good) {
            self::assertSame($good, KeyId::fromString($good)->value);
        }
        foreach (['', '-lead', '.lead', 'has space', "new\nline", 'ünï', str_repeat('a', 65), 'a/b', "nul\0"] as $bad) {
            try {
                KeyId::fromString($bad);
                self::fail('Accepted key id ' . json_encode($bad));
            } catch (InvalidKeyException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testKeyMaterialMustBe32BytesWithRealVariety(): void
    {
        $id = KeyId::fromString('k');
        foreach ([0, 16, 31, 33, 64] as $length) {
            try {
                EncryptionKey::active($id, substr(Keys::material('x') . Keys::material('y'), 0, $length));
                self::fail("Accepted {$length} bytes");
            } catch (InvalidKeyException) {
                $this->addToAssertionCount(1);
            }
        }
        foreach ([str_repeat("\0", 32), str_repeat('A', 32), str_repeat('ab', 16)] as $weak) {
            try {
                EncryptionKey::active($id, $weak);
                self::fail('Accepted a degenerate key');
            } catch (InvalidKeyException) {
                $this->addToAssertionCount(1);
            }
        }
        self::assertSame(KeyState::Active, EncryptionKey::active($id, Keys::material('ok'))->state);
    }

    public function testGenerateUsesTheInjectedRandomSourceAndFailsClosed(): void
    {
        $key = EncryptionKey::generate(KeyId::fromString('gen'));
        self::assertSame(32, strlen($key->material()));

        foreach ([new FailingRandom(), new ShortRandom(), new HostileRandom(), new FixedRandom()] as $random) {
            try {
                EncryptionKey::generate(KeyId::fromString('gen'), $random);
                self::fail('A broken random source generated a key.');
            } catch (RandomnessException $failure) {
                self::assertNull($failure->getPrevious());
                self::assertStringNotContainsString('tok_SECRET_VALUE', $failure->getMessage());
            }
        }
    }

    public function testBase64InputAcceptsStandardAndUrlSafeAndRejectsGarbage(): void
    {
        $raw = Keys::material('b64');
        $id = KeyId::fromString('b');
        self::assertSame($raw, EncryptionKey::fromBase64($id, base64_encode($raw))->material());
        self::assertSame($raw, EncryptionKey::fromBase64($id, rtrim(strtr(base64_encode($raw), '+/', '-_'), '='))->material());
        $this->expectException(InvalidKeyException::class);
        EncryptionKey::fromBase64($id, 'not base64 !!');
    }

    public function testKeyMaterialNeverAppearsInDumpsExportsSerializationOrCasts(): void
    {
        $key = Keys::active('dump');
        $raw = $key->material();
        $hex = bin2hex($raw);
        $b64 = base64_encode($raw);

        ob_start();
        var_dump($key);
        print_r($key);
        var_export($key);
        $dump = (string) ob_get_clean();
        $dump .= json_encode($key) . print_r((array) $key, true);
        foreach ([$raw, $hex, $b64, rtrim(strtr($b64, '+/', '-_'), '=')] as $needle) {
            self::assertStringNotContainsString($needle, $dump);
        }
        self::assertStringContainsString('[REDACTED]', $dump);

        $this->expectException(\LogicException::class);
        serialize($key);
    }

    public function testKeysCannotBeCloned(): void
    {
        $this->expectException(\Error::class);
        $copy = clone Keys::active('c');
        unset($copy);
    }

    public function testRevokedKeysCarryNoMaterialAndCannotBeRestored(): void
    {
        $revoked = EncryptionKey::revoked(KeyId::fromString('gone'));
        self::assertSame(KeyState::Revoked, $revoked->state);
        try {
            $revoked->material();
            self::fail('A revoked key exposed material.');
        } catch (InvalidKeyException) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(InvalidKeyException::class);
        $revoked->withState(KeyState::Active);
    }

    public function testKeyringRequiresExactlyOneActiveUniqueKey(): void
    {
        $bad = [
            'empty' => [],
            'no active' => [Keys::decryptOnly('a')],
            'two active' => [Keys::active('a'), Keys::active('b')],
            'duplicate' => [Keys::active('a'), Keys::decryptOnly('a', 'other')],
        ];
        foreach ($bad as $name => $keys) {
            try {
                new Keyring(...$keys);
                self::fail("Accepted keyring: {$name}");
            } catch (InvalidKeyException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testRotateAndRevokeReturnNewKeyringsAndNeverTouchTheOriginal(): void
    {
        $one = new Keyring(Keys::active('a'));
        $two = $one->rotate(Keys::active('b'));
        self::assertSame('a', $one->activeKey()->id->value);
        self::assertSame('b', $two->activeKey()->id->value);
        self::assertSame('decrypt-only', $two->describe()[0]['state']);

        $three = $two->revoke(KeyId::fromString('a'));
        self::assertSame(KeyState::DecryptOnly, $two->keyFor(KeyId::fromString('a'))->state);
        try {
            $three->keyFor(KeyId::fromString('a'));
            self::fail('A revoked key was returned.');
        } catch (KeyRevokedException) {
            $this->addToAssertionCount(1);
        }
        try {
            $two->revoke(KeyId::fromString('b'));
            self::fail('The active key was revoked.');
        } catch (InvalidKeyException) {
            $this->addToAssertionCount(1);
        }
        try {
            $two->rotate(Keys::active('a', 'again'));
            self::fail('A key id was reused.');
        } catch (InvalidKeyException) {
            $this->addToAssertionCount(1);
        }
        try {
            $two->rotate(Keys::decryptOnly('c'));
            self::fail('A decrypt-only key was made active.');
        } catch (InvalidKeyException) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(KeyNotFoundException::class);
        $two->revoke(KeyId::fromString('missing'));
    }

    public function testKeyringDescriptionContainsOnlyIdsAndStates(): void
    {
        $ring = (new Keyring(Keys::active('a')))->rotate(Keys::active('b'));
        self::assertSame([['id' => 'a', 'state' => 'decrypt-only'], ['id' => 'b', 'state' => 'active']], $ring->describe());
        self::assertStringNotContainsString(bin2hex(Keys::material('a')), json_encode($ring->describe(), JSON_THROW_ON_ERROR));
    }
}
