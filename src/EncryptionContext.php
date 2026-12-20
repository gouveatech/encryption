<?php

declare(strict_types=1);

namespace GouveaTech\Encryption;

use GouveaTech\Encryption\Exception\InvalidContextException;

/**
 * Authenticated context: a purpose, an optional tenant and optional extra associated data.
 *
 * The context is never stored in the envelope. The caller supplies it again to decrypt, and it is mixed
 * into both the key derivation and the AEAD associated data, so data encrypted for one tenant or purpose
 * cannot be decrypted (or moved) under another.
 */
final class EncryptionContext
{
    public const MAX_ASSOCIATED_ENTRIES = 16;

    /** @var array<string, string> */
    private readonly array $associated;

    /** @param array<string, string> $associated */
    private function __construct(
        public readonly string $purpose,
        public readonly ?string $tenant,
        array $associated,
    ) {
        $this->associated = $associated;
    }

    /**
     * @param string $purpose what the data is for, e.g. "oauth-refresh-token"
     * @param array<array-key, mixed> $associated extra bound values, e.g. ["record" => "42"]; validated at runtime
     */
    public static function for(string $purpose, ?string $tenant = null, array $associated = []): self
    {
        if (preg_match('/\A[a-z0-9][a-z0-9._:-]{0,63}\z/', $purpose) !== 1) {
            throw new InvalidContextException('A purpose must be 1 to 64 lowercase letters, digits, dot, underscore, colon or hyphen.');
        }
        if ($tenant !== null && preg_match('/\A[A-Za-z0-9._:-]{1,128}\z/', $tenant) !== 1) {
            throw new InvalidContextException('A tenant must be 1 to 128 letters, digits, dot, underscore, colon or hyphen.');
        }
        if (count($associated) > self::MAX_ASSOCIATED_ENTRIES) {
            throw new InvalidContextException('Too many associated entries.');
        }
        $clean = [];
        foreach ($associated as $name => $value) {
            if (!is_string($name) || !is_string($value)) {
                throw new InvalidContextException('Associated data must map string names to string values.');
            }
            if (preg_match('/\A[a-z0-9_.-]{1,32}\z/', $name) !== 1 || strlen($value) > 256) {
                throw new InvalidContextException('An associated name must be 1 to 32 safe characters and a value at most 256 bytes.');
            }
            $clean[$name] = $value;
        }
        ksort($clean, SORT_STRING);

        return new self($purpose, $tenant, $clean);
    }

    /** Canonical, unambiguous, length-prefixed encoding used for key derivation and AAD. */
    public function canonical(): string
    {
        $out = 'p' . pack('N', strlen($this->purpose)) . $this->purpose;
        $out .= $this->tenant === null ? 'n' : 't' . pack('N', strlen($this->tenant)) . $this->tenant;
        $out .= 'a' . pack('N', count($this->associated));
        foreach ($this->associated as $name => $value) {
            $name = (string) $name;
            $out .= pack('N', strlen($name)) . $name . pack('N', strlen($value)) . $value;
        }

        return $out;
    }

    /** @return array<string, string|null> */
    public function __debugInfo(): array
    {
        return ['purpose' => $this->purpose, 'tenant' => $this->tenant === null ? null : '[set]', 'associated' => '[' . count($this->associated) . ' entries]'];
    }
}
