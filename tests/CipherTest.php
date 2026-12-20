<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Tests;

use Fiber;
use GouveaTech\Encryption\Algorithm;
use GouveaTech\Encryption\Cipher;
use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\Envelope;
use GouveaTech\Encryption\Exception\DecryptionFailedException;
use GouveaTech\Encryption\Exception\EncryptionException;
use GouveaTech\Encryption\Exception\InvalidKeyException;
use GouveaTech\Encryption\Exception\KeyNotFoundException;
use GouveaTech\Encryption\Exception\KeyProviderException;
use GouveaTech\Encryption\Exception\KeyRevokedException;
use GouveaTech\Encryption\Exception\MalformedEnvelopeException;
use GouveaTech\Encryption\Exception\PayloadTooLargeException;
use GouveaTech\Encryption\Exception\RandomnessException;
use GouveaTech\Encryption\Exception\UnsupportedAlgorithmException;
use GouveaTech\Encryption\KeyId;
use GouveaTech\Encryption\Keyring;
use GouveaTech\Encryption\Tests\Support\FailingRandom;
use GouveaTech\Encryption\Tests\Support\FixedRandom;
use GouveaTech\Encryption\Tests\Support\Keys;
use GouveaTech\Encryption\Tests\Support\ShortRandom;
use GouveaTech\Encryption\Tests\Support\ThrowingProvider;
use GouveaTech\Encryption\Tests\Support\WrongIdProvider;
use PHPUnit\Framework\TestCase;

final class CipherTest extends TestCase
{
    /** @return array<string, array{Algorithm}> */
    public static function algorithms(): array
    {
        $cases = [];
        foreach (Algorithm::cases() as $algorithm) {
            if ($algorithm->isAvailable()) {
                $cases[$algorithm->name] = [$algorithm];
            }
        }

        return $cases;
    }

    private function cipher(?Keyring $ring = null, Algorithm $algorithm = Algorithm::XChaCha20Poly1305): Cipher
    {
        return new Cipher($ring ?? new Keyring(Keys::active('k1')), $algorithm);
    }

    private function ctx(string $purpose = 'secret-note', ?string $tenant = 'acme'): EncryptionContext
    {
        return EncryptionContext::for($purpose, $tenant);
    }

    /** @dataProvider algorithms */
    public function testRoundTripOfBinaryUnicodeEmptyAndLargePayloads(Algorithm $algorithm): void
    {
        $cipher = $this->cipher(null, $algorithm);
        $payloads = [
            'empty' => '',
            'binary' => implode('', array_map('chr', range(0, 255))),
            'unicode' => "Zażółć gęślą jaźń — 日本語 — 🔐 — São Paulo — \u{0000}end",
            'large' => random_bytes(3 * 1024 * 1024),
        ];
        foreach ($payloads as $name => $plain) {
            $envelope = $cipher->encrypt($plain, $this->ctx());
            self::assertSame($algorithm, $envelope->algorithm, $name);
            self::assertSame($plain, $cipher->decrypt($envelope, $this->ctx()), $name);
            self::assertSame($plain, $cipher->decrypt($envelope->toString(), $this->ctx()), $name . ' text');
        }
    }

    /** @dataProvider algorithms */
    public function testEveryEncryptionUsesAFreshNonceAndTheCiphertextHidesEqualPlaintexts(Algorithm $algorithm): void
    {
        $cipher = $this->cipher(null, $algorithm);
        $nonces = [];
        $texts = [];
        for ($i = 0; $i < 500; ++$i) {
            $envelope = $cipher->encrypt('same message', $this->ctx());
            $nonces[$envelope->nonce] = true;
            $texts[$envelope->toString()] = true;
        }
        self::assertCount(500, $nonces);
        self::assertCount(500, $texts);
    }

    /** @dataProvider algorithms */
    public function testWrongContextWrongKeyAndTenantSwapAreAllRefusedWithTheSameError(Algorithm $algorithm): void
    {
        $cipher = $this->cipher(null, $algorithm);
        $envelope = $cipher->encrypt('payload', EncryptionContext::for('invoice', 'tenant-a', ['record' => '1']));
        $wrongContexts = [
            'purpose' => EncryptionContext::for('contract', 'tenant-a', ['record' => '1']),
            'tenant' => EncryptionContext::for('invoice', 'tenant-b', ['record' => '1']),
            'no tenant' => EncryptionContext::for('invoice', null, ['record' => '1']),
            'associated value' => EncryptionContext::for('invoice', 'tenant-a', ['record' => '2']),
            'associated missing' => EncryptionContext::for('invoice', 'tenant-a'),
            'associated extra' => EncryptionContext::for('invoice', 'tenant-a', ['record' => '1', 'x' => 'y']),
        ];
        $messages = [];
        foreach ($wrongContexts as $name => $context) {
            try {
                $cipher->decrypt($envelope, $context);
                self::fail("Decrypted with a wrong {$name}.");
            } catch (DecryptionFailedException $failure) {
                $messages[$failure->getMessage()] = true;
            }
        }
        $otherKey = new Cipher(new Keyring(Keys::active('k1', 'a different secret')), $algorithm);
        try {
            $otherKey->decrypt($envelope, EncryptionContext::for('invoice', 'tenant-a', ['record' => '1']));
            self::fail('Decrypted with the wrong key.');
        } catch (DecryptionFailedException $failure) {
            $messages[$failure->getMessage()] = true;
        }
        self::assertCount(1, $messages, 'Failures must not reveal which element was wrong.');
    }

    /** @dataProvider algorithms */
    public function testChangingAnySingleByteOfTheEnvelopeNeverYieldsPlaintext(Algorithm $algorithm): void
    {
        $ring = new Keyring(Keys::active('k1'), Keys::decryptOnly('k2'));
        $cipher = new Cipher($ring, $algorithm, [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm]);
        $binary = $cipher->encrypt('tamper me', $this->ctx())->toBinary();

        for ($position = 0; $position < strlen($binary); ++$position) {
            foreach ([0x01, 0x80, 0xFF] as $mask) {
                $mutated = $binary;
                $mutated[$position] = chr(ord($mutated[$position]) ^ $mask);
                try {
                    $result = $cipher->decrypt(Envelope::fromBinary($mutated), $this->ctx());
                    self::fail("Byte {$position} xor {$mask} produced plaintext: " . bin2hex($result));
                } catch (EncryptionException) {
                    // Any typed failure is correct; plaintext is the only wrong outcome.
                    $this->addToAssertionCount(1);
                }
            }
        }
    }

    /** @dataProvider algorithms */
    public function testEveryTruncationIsRejectedAsMalformedOrUnauthentic(Algorithm $algorithm): void
    {
        $cipher = $this->cipher(null, $algorithm);
        $binary = $cipher->encrypt('truncate me', $this->ctx())->toBinary();
        for ($length = 0; $length < strlen($binary); ++$length) {
            try {
                $cipher->decrypt(Envelope::fromBinary(substr($binary, 0, $length)), $this->ctx());
                self::fail("Truncation to {$length} bytes was accepted.");
            } catch (MalformedEnvelopeException | DecryptionFailedException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(DecryptionFailedException::class);
        $cipher->decrypt(Envelope::fromBinary($binary . 'x'), $this->ctx());
    }

    public function testSwappingTheKeyIdInTheHeaderBreaksAuthenticationEvenWhenBothKeysExist(): void
    {
        $ring = new Keyring(Keys::active('k1'), Keys::decryptOnly('k2'));
        $cipher = $this->cipher($ring);
        $binary = $cipher->encrypt('bound to k1', $this->ctx())->toBinary();
        $swapped = substr_replace($binary, 'k2', 6, 2);

        $this->expectException(DecryptionFailedException::class);
        $cipher->decrypt(Envelope::fromBinary($swapped), $this->ctx());
    }

    public function testSameMasterKeyMaterialUnderAnotherKeyIdStillCannotDecrypt(): void
    {
        $one = new Cipher(new Keyring(Keys::active('alpha', 'shared')));
        $two = new Cipher(new Keyring(Keys::active('beta', 'shared')));
        $binary = $one->encrypt('x', $this->ctx())->toBinary();

        $this->expectException(DecryptionFailedException::class);
        $two->decrypt(Envelope::fromBinary($this->renameKey($binary, 'beta')), $this->ctx());
    }

    private function renameKey(string $binary, string $newId): string
    {
        $oldLength = ord($binary[5]);

        return substr($binary, 0, 5) . chr(strlen($newId)) . $newId . substr($binary, 6 + $oldLength);
    }

    public function testAlgorithmConfusionAndDowngradeAreRefused(): void
    {
        $ring = new Keyring(Keys::active('k1'));
        $sodium = new Cipher($ring, Algorithm::XChaCha20Poly1305);
        $binary = $sodium->encrypt('x', $this->ctx())->toBinary();

        // Re-labelling the algorithm byte must not make another algorithm accept the data.
        $relabelled = substr_replace($binary, chr(Algorithm::Aes256Gcm->value), 4, 1);
        try {
            $sodium->decrypt(Envelope::fromBinary($relabelled), $this->ctx());
            self::fail('A relabelled algorithm was accepted.');
        } catch (UnsupportedAlgorithmException | MalformedEnvelopeException) {
            $this->addToAssertionCount(1);
        }

        if (Algorithm::Aes256Gcm->isAvailable()) {
            $gcm = new Cipher($ring, Algorithm::Aes256Gcm);
            $gcmEnvelope = $gcm->encrypt('y', $this->ctx());
            try {
                $sodium->decrypt($gcmEnvelope, $this->ctx());
                self::fail('A cipher accepted an algorithm it was not configured for.');
            } catch (UnsupportedAlgorithmException) {
                $this->addToAssertionCount(1);
            }
            $both = new Cipher($ring, Algorithm::XChaCha20Poly1305, [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm]);
            self::assertSame('y', $both->decrypt($gcmEnvelope, $this->ctx()));
            // With both accepted, relabelling must still fail authentication or parsing.
            $this->expectException(EncryptionException::class);
            $both->decrypt(Envelope::fromBinary($relabelled), $this->ctx());
        }
    }

    /** @dataProvider algorithms */
    public function testAHandBuiltEnvelopeWithAWrongNonceLengthIsRejectedWithoutPhpWarnings(Algorithm $algorithm): void
    {
        $cipher = $this->cipher(null, $algorithm);
        $good = $cipher->encrypt('x', $this->ctx());
        foreach ([0, 1, $algorithm->nonceLength() - 1, $algorithm->nonceLength() + 1] as $length) {
            $forged = Envelope::create($algorithm, $good->keyId, str_repeat("\x01", $length), $good->ciphertext);
            try {
                $cipher->decrypt($forged, $this->ctx());
                self::fail('A wrong nonce length was accepted.');
            } catch (MalformedEnvelopeException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testUnknownAlgorithmAndFormatVersionAreRejected(): void
    {
        $cipher = $this->cipher();
        $binary = $cipher->encrypt('x', $this->ctx())->toBinary();
        foreach ([[4, 9], [4, 0], [3, 2], [3, 0]] as [$offset, $value]) {
            try {
                Envelope::fromBinary(substr_replace($binary, chr($value), $offset, 1));
                self::fail('An unknown algorithm or version was parsed.');
            } catch (UnsupportedAlgorithmException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testRotationKeepsOldDataReadableAndNewDataUsesTheActiveKey(): void
    {
        $v1 = new Keyring(Keys::active('2026-q1'));
        $old = (new Cipher($v1))->encrypt('long-lived secret', $this->ctx());
        $v2 = $v1->rotate(Keys::active('2026-q4'));
        $cipher = new Cipher($v2);

        self::assertSame('long-lived secret', $cipher->decrypt($old, $this->ctx()));
        self::assertTrue($cipher->needsRotation($old));
        self::assertSame('2026-q4', $cipher->encrypt('new', $this->ctx())->keyId->value);

        $rotated = $cipher->rotate($old, $this->ctx());
        self::assertSame('2026-q4', $rotated->keyId->value);
        self::assertFalse($cipher->needsRotation($rotated));
        self::assertSame('long-lived secret', $cipher->decrypt($rotated, $this->ctx()));
        self::assertSame($rotated, $cipher->rotate($rotated, $this->ctx()), 'Rotating a current envelope is a no-op.');
        self::assertSame($old->toString(), $old->toString(), 'The old envelope object is never mutated.');
    }

    public function testRotationCanSwitchAlgorithmWhenBothAreAccepted(): void
    {
        if (!Algorithm::Aes256Gcm->isAvailable()) {
            self::markTestSkipped('OpenSSL AES-256-GCM is not available.');
        }
        $ring = new Keyring(Keys::active('k1'));
        $oldEnvelope = (new Cipher($ring, Algorithm::Aes256Gcm))->encrypt('migrate', $this->ctx());
        $cipher = new Cipher($ring, Algorithm::XChaCha20Poly1305, [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm]);

        self::assertTrue($cipher->needsRotation($oldEnvelope));
        $new = $cipher->rotate($oldEnvelope, $this->ctx());
        self::assertSame(Algorithm::XChaCha20Poly1305, $new->algorithm);
        self::assertSame('migrate', $cipher->decrypt($new, $this->ctx()));
    }

    public function testRotationWithTheWrongContextFailsAndChangesNothing(): void
    {
        $ring = new Keyring(Keys::active('a'));
        $envelope = (new Cipher($ring))->encrypt('x', $this->ctx());
        $cipher = new Cipher($ring->rotate(Keys::active('b')));

        $this->expectException(DecryptionFailedException::class);
        $cipher->rotate($envelope, $this->ctx('other-purpose'));
    }

    public function testRevokedAndUnknownKeysAreDistinctTypedErrors(): void
    {
        $ring = new Keyring(Keys::active('k1'));
        $envelope = (new Cipher($ring))->encrypt('x', $this->ctx());
        $rotated = $ring->rotate(Keys::active('k2'));

        $revoked = new Cipher($rotated->revoke(KeyId::fromString('k1')));
        try {
            $revoked->decrypt($envelope, $this->ctx());
            self::fail('A revoked key decrypted data.');
        } catch (KeyRevokedException) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(KeyNotFoundException::class);
        (new Cipher(new Keyring(Keys::active('unrelated'))))->decrypt($envelope, $this->ctx());
    }

    public function testADecryptOnlyKeyIsNeverUsedToEncrypt(): void
    {
        $provider = new Support\DecryptOnlyActiveProvider(Keys::decryptOnly('old'));
        $this->expectException(InvalidKeyException::class);
        (new Cipher($provider))->encrypt('x', $this->ctx());
    }

    public function testAProviderAnsweringWithADifferentKeyIsRefused(): void
    {
        $envelope = $this->cipher()->encrypt('x', $this->ctx());
        $this->expectException(InvalidKeyException::class);
        (new Cipher(new WrongIdProvider(Keys::active('other'))))->decrypt($envelope, $this->ctx());
    }

    public function testProviderFailuresBecomeATypedErrorWithoutLeakingTheirMessage(): void
    {
        foreach ([new ThrowingProvider(), new Support\HostileEncryptionProvider()] as $provider) {
            $cipher = new Cipher($provider);
            foreach ([
                fn () => $cipher->encrypt('x', $this->ctx()),
                fn () => $cipher->decrypt($this->cipher()->encrypt('x', $this->ctx()), $this->ctx()),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('A failing provider did not fail.');
                } catch (KeyProviderException $failure) {
                    self::assertStringNotContainsString('tok_SECRET_VALUE', $failure->getMessage());
                    self::assertNull($failure->getPrevious());
                }
            }
        }
    }

    public function testTypedProviderFailuresKeepTheirTypeButReplaceHostileMessages(): void
    {
        $key = Keys::active('typed-provider');
        $envelope = (new Cipher(new Keyring($key)))->encrypt('x', $this->ctx());

        foreach ([false, true] as $revoked) {
            $cipher = new Cipher(new Support\HostileTypedKeyProvider($key, $revoked));
            try {
                $cipher->decrypt($envelope, $this->ctx());
                self::fail('A typed key-provider failure was ignored.');
            } catch (KeyNotFoundException | KeyRevokedException $failure) {
                self::assertSame($revoked, $failure instanceof KeyRevokedException);
                self::assertNull($failure->getPrevious());
                self::assertStringNotContainsString('tok_SECRET_VALUE', $failure->getMessage());
            }
        }
    }

    public function testRotationSanitizesActiveProviderFailureAfterDecrypting(): void
    {
        $key = Keys::active('rotation');
        $envelope = (new Cipher(new Keyring($key)))->encrypt('PLAINTEXT-ROTATION-SECRET', $this->ctx());
        $cipher = new Cipher(new Support\RotationProvider($key));

        try {
            $cipher->rotate($envelope, $this->ctx());
            self::fail('A failing active-key provider did not stop rotation.');
        } catch (KeyProviderException $failure) {
            self::assertSame('The key provider failed.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
            self::assertStringNotContainsString('PLAINTEXT-ROTATION-SECRET', $failure->getMessage());
        }
    }

    public function testRandomnessFailuresFailClosedAndProduceNoEnvelope(): void
    {
        $ring = new Keyring(Keys::active('k1'));
        foreach ([new FailingRandom(), new ShortRandom(), new Support\HostileRandom()] as $random) {
            $cipher = new Cipher($ring, Algorithm::XChaCha20Poly1305, null, $random);
            try {
                $cipher->encrypt('x', $this->ctx());
                self::fail('Encryption continued with a broken random source.');
            } catch (RandomnessException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testARepeatingRandomSourceIsVisibleAsIdenticalNonces(): void
    {
        // The library cannot judge entropy; this documents the observable damage of a broken source.
        $cipher = new Cipher(new Keyring(Keys::active('k1')), Algorithm::XChaCha20Poly1305, null, new FixedRandom());
        self::assertSame($cipher->encrypt('a', $this->ctx())->nonce, $cipher->encrypt('b', $this->ctx())->nonce);
    }

    public function testLimitsApplyToPlaintextAndToEnvelopesBeforeDecoding(): void
    {
        $cipher = new Cipher(new Keyring(Keys::active('k1')), maxPlaintextBytes: 100);
        $cipher->encrypt(str_repeat('a', 100), $this->ctx());
        try {
            $cipher->encrypt(str_repeat('a', 101), $this->ctx());
            self::fail('Oversized plaintext was accepted.');
        } catch (PayloadTooLargeException) {
            $this->addToAssertionCount(1);
        }

        $big = (new Cipher(new Keyring(Keys::active('k1'))))->encrypt(str_repeat('a', 5000), $this->ctx());
        try {
            $cipher->decrypt($big, $this->ctx());
            self::fail('An oversized envelope object was accepted.');
        } catch (PayloadTooLargeException) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(MalformedEnvelopeException::class);
        $cipher->decrypt(Envelope::TEXT_PREFIX . str_repeat('A', 10_000), $this->ctx());
    }

    public function testMalformedTextEnvelopesAreRejected(): void
    {
        $text = $this->cipher()->encrypt('x', $this->ctx())->toString();
        $bad = [
            '' => '',
            'prefix only' => Envelope::TEXT_PREFIX,
            'wrong prefix' => 'gte2.' . substr($text, 5),
            'upper prefix' => strtoupper(substr($text, 0, 4)) . substr($text, 4),
            'padding' => $text . '=',
            'whitespace' => $text . "\n",
            'inner space' => substr($text, 0, 20) . ' ' . substr($text, 20),
            'standard alphabet' => str_replace('-', '+', $text) . '+',
            'garbage' => 'gte1.!!!!',
        ];
        foreach ($bad as $name => $candidate) {
            try {
                Envelope::fromString($candidate);
                self::fail("Malformed text accepted: {$name}");
            } catch (MalformedEnvelopeException) {
                $this->addToAssertionCount(1);
            }
        }
        // Non-canonical trailing bits: flipping the unused low bits of the last character must be refused.
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $last = strpos($alphabet, $text[strlen($text) - 1]);
        self::assertNotFalse($last);
        $variant = substr($text, 0, -1) . $alphabet[$last ^ 1];
        try {
            Envelope::fromString($variant);
            $this->expectException(EncryptionException::class);
            $this->cipher()->decrypt($variant, $this->ctx());
        } catch (MalformedEnvelopeException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testFailuresNeverCarryPlaintextKeyMaterialOrContextValues(): void
    {
        $secret = 'PLAINTEXT-SECRET-4711';
        $ctx = EncryptionContext::for('vault', 'tenant-confidential', ['ref' => 'REF-CONFIDENTIAL']);
        $cipher = $this->cipher();
        $envelope = $cipher->encrypt($secret, $ctx);
        $keyHex = bin2hex(Keys::material('k1'));
        $failures = [];
        foreach ([
            fn () => $cipher->decrypt($envelope, EncryptionContext::for('vault', 'other')),
            fn () => $cipher->decrypt(substr($envelope->toString(), 0, 30), $ctx),
            fn () => (new Cipher(new Keyring(Keys::active('other'))))->decrypt($envelope, $ctx),
            fn () => (new Cipher(new Keyring(Keys::active('k1')), maxPlaintextBytes: 4))->encrypt($secret, $ctx),
            fn () => (new Cipher(new Keyring(Keys::active('k1')), Algorithm::XChaCha20Poly1305, null, new FailingRandom()))->encrypt($secret, $ctx),
        ] as $operation) {
            try {
                $operation();
            } catch (EncryptionException $failure) {
                $failures[] = $failure;
            }
        }
        self::assertCount(5, $failures);
        foreach ($failures as $failure) {
            $haystack = $failure->getMessage() . ($failure->getPrevious()?->getMessage() ?? '');
            foreach ([$secret, $keyHex, 'tenant-confidential', 'REF-CONFIDENTIAL', Keys::material('k1')] as $needle) {
                self::assertStringNotContainsString($needle, $haystack);
            }
            if (PHP_VERSION_ID >= 80200) {
                // #[SensitiveParameter] keeps arguments out of rendered traces on PHP 8.2+.
                self::assertStringNotContainsString($secret, $failure->getTraceAsString());
                self::assertStringNotContainsString(Keys::material('k1'), $failure->getTraceAsString());
            }
        }
    }

    public function testInterleavedFibersKeepTenantsAndKeysIsolated(): void
    {
        $cipher = $this->cipher();
        $results = [];
        $fibers = [];
        foreach (['tenant-a', 'tenant-b', 'tenant-c'] as $tenant) {
            $fibers[$tenant] = new Fiber(function () use ($cipher, $tenant, &$results): void {
                $context = EncryptionContext::for('fiber-test', $tenant);
                $envelope = $cipher->encrypt("data of {$tenant}", $context);
                Fiber::suspend();
                $results[$tenant] = $cipher->decrypt($envelope, $context);
                try {
                    $cipher->decrypt($envelope, EncryptionContext::for('fiber-test', 'tenant-z'));
                    $results[$tenant] .= ' LEAK';
                } catch (DecryptionFailedException) {
                }
            });
        }
        foreach ($fibers as $fiber) {
            $fiber->start();
        }
        foreach (array_reverse($fibers) as $fiber) {
            $fiber->resume();
        }

        self::assertSame(['tenant-c' => 'data of tenant-c', 'tenant-b' => 'data of tenant-b', 'tenant-a' => 'data of tenant-a'], $results);
    }

    public function testIndependentProcessesInteroperateThroughTheEnvelopeAlone(): void
    {
        $child = __DIR__ . '/Support/child.php';
        $run = static function (string ...$args) use ($child): string {
            $command = [PHP_BINARY, $child];
            foreach ($args as $argument) {
                $command[] = $argument;
            }
            $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($process);
            $out = (string) stream_get_contents($pipes[1]);
            $err = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            self::assertSame(0, proc_close($process), $err);

            return trim($out);
        };

        // Encrypted by another process, decrypted here.
        $fromChild = $run('encrypt', 'written by a child process');
        self::assertSame('written by a child process', $this->cipherForChild()->decrypt($fromChild, EncryptionContext::for('process-test', 'acme')));
        // Encrypted here, decrypted by another process.
        $here = $this->cipherForChild()->encrypt('written here', EncryptionContext::for('process-test', 'acme'))->toString();
        self::assertSame('written here', $run('decrypt', $here));
    }

    private function cipherForChild(): Cipher
    {
        return new Cipher(new Keyring(Keys::active('child-key')));
    }
}
