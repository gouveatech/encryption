<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

use GouveaTech\Encryption\Contract\DecryptorInterface;
use GouveaTech\Encryption\Contract\EncryptorInterface;
use GouveaTech\Encryption\Contract\KeyProviderInterface;
use GouveaTech\Encryption\Exception\DecryptionFailedException;
use GouveaTech\Encryption\Exception\EncryptionFailedException;
use GouveaTech\Encryption\Exception\InvalidKeyException;
use GouveaTech\Encryption\Exception\KeyNotFoundException;
use GouveaTech\Encryption\Exception\KeyProviderException;
use GouveaTech\Encryption\Exception\KeyRevokedException;
use GouveaTech\Encryption\Exception\MalformedEnvelopeException;
use GouveaTech\Encryption\Exception\PayloadTooLargeException;
use GouveaTech\Encryption\Exception\RandomnessException;
use GouveaTech\Encryption\Exception\UnsupportedAlgorithmException;
use GouveaTech\Encryption\Internal\Aes256Gcm;
use GouveaTech\Encryption\Internal\AeadInterface;
use GouveaTech\Encryption\Internal\XChaCha20Poly1305;
use GouveaTech\Encryption\Random\RandomBytesInterface;
use GouveaTech\Encryption\Random\SystemRandom;

/**
 * Authenticated encryption with versioned envelopes, authenticated context and key rotation.
 *
 * Per message: a fresh random nonce, and a subkey derived with HKDF-SHA256 from the master key, the
 * algorithm, the key id and the context. The envelope header and the context are the AEAD associated
 * data. Plaintext is returned only after the tag verified.
 *
 * Encryption does not replace authorization, database isolation or external secret management.
 */
final class Cipher implements EncryptorInterface, DecryptorInterface
{
    public const DEFAULT_MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024;

    private const KDF_LABEL = "gouveatech/encryption/v1\0";
    private const AAD_LABEL = "GT-ENC-AAD-v1\0";

    /** @var list<Algorithm> */
    private readonly array $accepted;
    private readonly RandomBytesInterface $random;
    private readonly int $maxEnvelopeBytes;

    /**
     * @param list<Algorithm>|null $acceptedAlgorithms algorithms accepted when decrypting; default is only
     *        the encryption algorithm, so an envelope cannot downgrade or switch the algorithm
     */
    public function __construct(
        private readonly KeyProviderInterface $keys,
        private readonly Algorithm $algorithm = Algorithm::XChaCha20Poly1305,
        ?array $acceptedAlgorithms = null,
        ?RandomBytesInterface $random = null,
        private readonly int $maxPlaintextBytes = self::DEFAULT_MAX_PLAINTEXT_BYTES,
    ) {
        if ($maxPlaintextBytes < 1 || $maxPlaintextBytes > 1024 * 1024 * 1024) {
            throw new \InvalidArgumentException('The plaintext limit must be between 1 byte and 1 GiB.');
        }
        $accepted = $acceptedAlgorithms ?? [$algorithm];
        if (!in_array($algorithm, $accepted, true)) {
            $accepted[] = $algorithm;
        }
        foreach ($accepted as $candidate) {
            if (!$candidate->isAvailable()) {
                throw new UnsupportedAlgorithmException("The algorithm {$candidate->name} is not available in this PHP runtime; there is no fallback.");
            }
        }
        $this->accepted = array_values(array_unique($accepted, SORT_REGULAR));
        $this->random = $random ?? new SystemRandom();
        $this->maxEnvelopeBytes = $maxPlaintextBytes + 6 + KeyId::MAX_LENGTH + 24 + 16;
    }

    public function encrypt(#[\SensitiveParameter] string $plaintext, EncryptionContext $context): Envelope
    {
        if (strlen($plaintext) > $this->maxPlaintextBytes) {
            throw new PayloadTooLargeException('The plaintext exceeds the configured limit.');
        }
        $key = $this->provideActive();
        try {
            $nonce = $this->random->bytes($this->algorithm->nonceLength());
        } catch (\Throwable) {
            throw new RandomnessException('The random source failed.');
        }
        if (strlen($nonce) !== $this->algorithm->nonceLength()) {
            throw new RandomnessException('The random source returned the wrong number of bytes.');
        }

        $envelope = Envelope::create($this->algorithm, $key->id, $nonce, '');
        $subkey = $this->subkey($key, $this->algorithm, $context);
        try {
            $ciphertext = $this->aead($this->algorithm)->encrypt($plaintext, $this->aad($envelope->header(), $context), $nonce, $subkey);
        } finally {
            $this->wipe($subkey);
        }

        return Envelope::create($this->algorithm, $key->id, $nonce, $ciphertext);
    }

    public function decrypt(Envelope|string $envelope, EncryptionContext $context): string
    {
        if (is_string($envelope)) {
            $envelope = Envelope::fromString($envelope, $this->maxEnvelopeBytes);
        } elseif (strlen($envelope->ciphertext) > $this->maxPlaintextBytes + 16) {
            throw new PayloadTooLargeException('The envelope exceeds the configured limit.');
        }
        if (!in_array($envelope->algorithm, $this->accepted, true)) {
            throw new UnsupportedAlgorithmException('The envelope algorithm is not accepted by this cipher.');
        }
        if (strlen($envelope->nonce) !== $envelope->algorithm->nonceLength()) {
            throw new MalformedEnvelopeException('The envelope nonce has the wrong length.');
        }

        $key = $this->provideFor($envelope->keyId);
        $subkey = $this->subkey($key, $envelope->algorithm, $context);
        try {
            $plain = $this->aead($envelope->algorithm)->decrypt(
                $envelope->ciphertext,
                $this->aad($envelope->header(), $context),
                $envelope->nonce,
                $subkey,
            );
        } finally {
            $this->wipe($subkey);
        }
        if ($plain === null) {
            throw new DecryptionFailedException('The data could not be decrypted or authenticated.');
        }

        return $plain;
    }

    /** True when the envelope was not written with the active key and the configured algorithm. */
    public function needsRotation(Envelope|string $envelope): bool
    {
        if (is_string($envelope)) {
            $envelope = Envelope::fromString($envelope, $this->maxEnvelopeBytes);
        }

        return $envelope->algorithm !== $this->algorithm || !$envelope->keyId->equals($this->provideActive()->id);
    }

    /**
     * Decrypt with the key named in the envelope and encrypt again with the active key and algorithm.
     * An envelope that is already current is returned unchanged, so rotation is idempotent. The caller
     * must store the result before discarding the old envelope.
     */
    public function rotate(Envelope|string $envelope, EncryptionContext $context): Envelope
    {
        if (is_string($envelope)) {
            $envelope = Envelope::fromString($envelope, $this->maxEnvelopeBytes);
        }
        $plain = $this->decrypt($envelope, $context);
        try {
            if (!$this->needsRotation($envelope)) {
                return $envelope;
            }

            return $this->encrypt($plain, $context);
        } finally {
            $this->wipe($plain);
        }
    }

    private function provideActive(): EncryptionKey
    {
        try {
            $key = $this->keys->activeKey();
        } catch (\Throwable) {
            throw new KeyProviderException('The key provider failed.');
        }
        if ($key->state !== KeyState::Active) {
            throw new InvalidKeyException('The key provider returned a key that is not active.');
        }

        return $key;
    }

    private function provideFor(KeyId $id): EncryptionKey
    {
        try {
            $key = $this->keys->keyFor($id);
        } catch (KeyNotFoundException) {
            throw new KeyNotFoundException('The key id named by the envelope is not available.');
        } catch (KeyRevokedException) {
            throw new KeyRevokedException('The key id named by the envelope was revoked.');
        } catch (\Throwable) {
            throw new KeyProviderException('The key provider failed.');
        }
        // A provider must never answer with a different key than the one named in the envelope.
        if (!$key->id->equals($id) || $key->state === KeyState::Revoked) {
            throw new InvalidKeyException('The key provider returned an unusable key.');
        }

        return $key;
    }

    private function subkey(EncryptionKey $key, Algorithm $algorithm, EncryptionContext $context): string
    {
        $info = self::KDF_LABEL . chr($algorithm->value) . chr(strlen($key->id->value)) . $key->id->value . $context->canonical();
        $master = $key->material();
        try {
            $derived = hash_hkdf('sha256', $master, EncryptionKey::LENGTH, $info);
            if (strlen($derived) !== EncryptionKey::LENGTH) {
                throw new EncryptionFailedException('Key derivation failed.');
            }

            return $derived;
        } finally {
            $this->wipe($master);
        }
    }

    private function aad(string $header, EncryptionContext $context): string
    {
        return self::AAD_LABEL . $header . $context->canonical();
    }

    private function aead(Algorithm $algorithm): AeadInterface
    {
        return match ($algorithm) {
            Algorithm::XChaCha20Poly1305 => new XChaCha20Poly1305(),
            Algorithm::Aes256Gcm => new Aes256Gcm(),
        };
    }

    private function wipe(?string &$secret): void
    {
        if (function_exists('sodium_memzero')) {
            sodium_memzero($secret);
        }
    }
}
