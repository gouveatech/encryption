<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

use GouveaTech\Encryption\Exception\MalformedEnvelopeException;
use GouveaTech\Encryption\Exception\UnsupportedAlgorithmException;

/**
 * A versioned, self-describing ciphertext.
 *
 * Binary layout (version 1): "GTE" | version(1) | algorithm id(1) | key id length(1) | key id | nonce | ciphertext+tag.
 * Text form: "gte1." followed by unpadded base64url of the binary form.
 * The header (everything up to and including the key id) is authenticated as associated data.
 */
final class Envelope
{
    public const VERSION = 1;
    public const TEXT_PREFIX = 'gte1.';
    public const MAGIC = 'GTE';
    /** Largest accepted binary envelope (default plaintext limit plus header, nonce and tag). */
    public const DEFAULT_MAX_BYTES = 16 * 1024 * 1024 + 256;

    private function __construct(
        public readonly Algorithm $algorithm,
        public readonly KeyId $keyId,
        public readonly string $nonce,
        public readonly string $ciphertext,
    ) {
    }

    /** @internal Built by the cipher after a successful encryption. */
    public static function create(Algorithm $algorithm, KeyId $keyId, string $nonce, string $ciphertext): self
    {
        return new self($algorithm, $keyId, $nonce, $ciphertext);
    }

    /** The authenticated header bytes. */
    public function header(): string
    {
        return self::MAGIC . chr(self::VERSION) . chr($this->algorithm->value) . chr(strlen($this->keyId->value)) . $this->keyId->value;
    }

    public function toBinary(): string
    {
        return $this->header() . $this->nonce . $this->ciphertext;
    }

    public function toString(): string
    {
        return self::TEXT_PREFIX . rtrim(strtr(base64_encode($this->toBinary()), '+/', '-_'), '=');
    }

    public function __toString(): string
    {
        return $this->toString();
    }

    public static function fromString(string $text, int $maxBinaryBytes = self::DEFAULT_MAX_BYTES): self
    {
        if (!str_starts_with($text, self::TEXT_PREFIX)) {
            throw new MalformedEnvelopeException('The envelope text does not start with the expected prefix.');
        }
        $body = substr($text, strlen(self::TEXT_PREFIX));
        // Reject before decoding so an oversized input never allocates its decoded copy.
        if (strlen($body) > intdiv($maxBinaryBytes * 4, 3) + 4) {
            throw new MalformedEnvelopeException('The envelope is larger than the accepted limit.');
        }
        if ($body === '' || preg_match('/\A[A-Za-z0-9_-]+\z/', $body) !== 1) {
            throw new MalformedEnvelopeException('The envelope text is not unpadded base64url.');
        }
        $binary = base64_decode(strtr($body, '-_', '+/'), true);
        // Canonical form only: re-encoding must reproduce the input, so one envelope has one text.
        if ($binary === false || rtrim(strtr(base64_encode($binary), '+/', '-_'), '=') !== $body) {
            throw new MalformedEnvelopeException('The envelope text is not canonical base64url.');
        }

        return self::fromBinary($binary, $maxBinaryBytes);
    }

    public static function fromBinary(string $binary, int $maxBinaryBytes = self::DEFAULT_MAX_BYTES): self
    {
        $length = strlen($binary);
        if ($length > $maxBinaryBytes) {
            throw new MalformedEnvelopeException('The envelope is larger than the accepted limit.');
        }
        if ($length < 7 || substr($binary, 0, 3) !== self::MAGIC) {
            throw new MalformedEnvelopeException('The envelope is truncated or has the wrong magic bytes.');
        }
        $version = ord($binary[3]);
        if ($version !== self::VERSION) {
            throw new UnsupportedAlgorithmException('The envelope format version is not supported.');
        }
        $algorithm = Algorithm::fromId(ord($binary[4]));
        if ($algorithm === null) {
            throw new UnsupportedAlgorithmException('The envelope algorithm is not known.');
        }
        $idLength = ord($binary[5]);
        if ($idLength < 1 || $idLength > KeyId::MAX_LENGTH) {
            throw new MalformedEnvelopeException('The envelope key id length is invalid.');
        }
        $nonceLength = $algorithm->nonceLength();
        $minimum = 6 + $idLength + $nonceLength + $algorithm->tagLength();
        if ($length < $minimum) {
            throw new MalformedEnvelopeException('The envelope is truncated.');
        }
        try {
            $keyId = KeyId::fromString(substr($binary, 6, $idLength));
        } catch (\Throwable) {
            throw new MalformedEnvelopeException('The envelope key id is invalid.');
        }
        $nonce = substr($binary, 6 + $idLength, $nonceLength);
        $ciphertext = substr($binary, 6 + $idLength + $nonceLength);

        return new self($algorithm, $keyId, $nonce, $ciphertext);
    }
}
