<?php

declare(strict_types=1);

namespace GouveaTech\Encryption\Tests;

use GouveaTech\Encryption\Algorithm;
use GouveaTech\Encryption\Cipher;
use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\Envelope;
use GouveaTech\Encryption\Exception\InvalidContextException;
use GouveaTech\Encryption\Internal\Aes256Gcm;
use GouveaTech\Encryption\Internal\XChaCha20Poly1305;
use GouveaTech\Encryption\Keyring;
use GouveaTech\Encryption\Tests\Support\FixedRandom;
use GouveaTech\Encryption\Tests\Support\Keys;
use PHPUnit\Framework\TestCase;

final class ContextAndVectorTest extends TestCase
{
    public function testContextValidationRejectsUnsafeValues(): void
    {
        $bad = [
            fn () => EncryptionContext::for(''),
            fn () => EncryptionContext::for('Upper'),
            fn () => EncryptionContext::for('has space'),
            fn () => EncryptionContext::for(str_repeat('a', 65)),
            fn () => EncryptionContext::for('ok', ''),
            fn () => EncryptionContext::for('ok', "te\nnant"),
            fn () => EncryptionContext::for('ok', str_repeat('t', 129)),
            fn () => EncryptionContext::for('ok', null, ['Bad Name' => 'v']),
            fn () => EncryptionContext::for('ok', null, ['n' => str_repeat('v', 257)]),
            fn () => EncryptionContext::for('ok', null, array_fill_keys(array_map(static fn (int $i): string => 'k' . $i, range(1, 17)), 'v')),
        ];
        foreach ($bad as $make) {
            try {
                $make();
                self::fail('An invalid context was accepted.');
            } catch (InvalidContextException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testCanonicalEncodingIsUnambiguousAndOrderIndependent(): void
    {
        // Concatenation tricks must not collide: ("a","bc") vs ("ab","c"), tenant vs associated data.
        $variants = [
            EncryptionContext::for('a', 'bc'),
            EncryptionContext::for('ab', 'c'),
            EncryptionContext::for('a', null, ['bc' => '']),
            EncryptionContext::for('a', null, ['b' => 'c']),
            EncryptionContext::for('a'),
            EncryptionContext::for('a', 'n'),
        ];
        $encoded = array_map(static fn (EncryptionContext $c): string => $c->canonical(), $variants);
        self::assertCount(count($variants), array_unique($encoded));

        self::assertSame(
            EncryptionContext::for('x', null, ['b' => '2', 'a' => '1'])->canonical(),
            EncryptionContext::for('x', null, ['a' => '1', 'b' => '2'])->canonical(),
        );
    }

    public function testContextDebugOutputHidesTenantAndAssociatedValues(): void
    {
        ob_start();
        print_r(EncryptionContext::for('p', 'tenant-secret-name', ['ref' => 'value-secret']));
        $out = (string) ob_get_clean();
        self::assertStringNotContainsString('tenant-secret-name', $out);
        self::assertStringNotContainsString('value-secret', $out);
    }

    public function testXChaCha20Poly1305MatchesTheDraftIrtfCfrgXchachaVector(): void
    {
        $key = (string) hex2bin('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
        $nonce = (string) hex2bin('404142434445464748494a4b4c4d4e4f5051525354555657');
        $aad = (string) hex2bin('50515253c0c1c2c3c4c5c6c7');
        $plain = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        $expected = 'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e'
            . 'c0875924c1c7987947deafd8780acf49';

        $aead = new XChaCha20Poly1305();
        self::assertSame($expected, bin2hex($aead->encrypt($plain, $aad, $nonce, $key)));
        self::assertSame($plain, $aead->decrypt((string) hex2bin($expected), $aad, $nonce, $key));
        self::assertNull($aead->decrypt((string) hex2bin($expected), $aad . 'x', $nonce, $key));
    }

    public function testAes256GcmMatchesTheMcGrewViegaTestCase16(): void
    {
        if (!Algorithm::Aes256Gcm->isAvailable()) {
            self::markTestSkipped('OpenSSL AES-256-GCM is not available.');
        }
        $key = (string) hex2bin('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
        $nonce = (string) hex2bin('cafebabefacedbaddecaf888');
        $aad = (string) hex2bin('feedfacedeadbeeffeedfacedeadbeefabaddad2');
        $plain = (string) hex2bin('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39');
        $expected = '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
            . '76fc6ece0f4e1768cddf8853bb2d551b';

        $aead = new Aes256Gcm();
        self::assertSame($expected, bin2hex($aead->encrypt($plain, $aad, $nonce, $key)));
        self::assertSame($plain, $aead->decrypt((string) hex2bin($expected), $aad, $nonce, $key));
        self::assertNull($aead->decrypt((string) hex2bin($expected), $aad, $nonce, str_repeat("\x01", 32)));
    }

    public function testEnvelopeFormatVersion1IsFrozenByAGoldenVector(): void
    {
        // Fixed key, fixed (insecure, test-only) nonce source and fixed context: the output must never change
        // within format version 1, otherwise data written by an earlier release would become unreadable.
        $cipher = new Cipher(new Keyring(Keys::active('golden')), Algorithm::XChaCha20Poly1305, null, new FixedRandom("\x2a"));
        $context = EncryptionContext::for('golden-test', 'tenant-1', ['record' => '7']);
        $envelope = $cipher->encrypt('golden plaintext', $context);

        $golden = 'gte1.R1RFAQEGZ29sZGVuKioqKioqKioqKioqKioqKioqKioqKioq0QrHQg1kJ7xzkzPmLkdipW1f4MlJ9G0wQ_ZKe2LlhUQ';
        self::assertSame($golden, $envelope->toString());
        self::assertSame('golden plaintext', $cipher->decrypt($golden, $context));
        self::assertSame($envelope->toBinary(), Envelope::fromString($golden)->toBinary());
    }
}
