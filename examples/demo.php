<?php

declare(strict_types=1);

use GouveaTech\Encryption\Algorithm;
use GouveaTech\Encryption\Cipher;
use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\Exception\DecryptionFailedException;
use GouveaTech\Encryption\KeyId;
use GouveaTech\Encryption\Keyring;

require dirname(__DIR__) . '/vendor/autoload.php';

// Synthetic keys, generated for this run. Real keys come from your secret store, never from source code.
$ring = new Keyring(EncryptionKey::generate(KeyId::fromString('2026-q1')));
$cipher = new Cipher($ring);
$context = EncryptionContext::for('oauth-refresh-token', 'tenant-acme', ['account' => 'account-demo-001']);

$envelope = $cipher->encrypt('synthetic-refresh-token', $context);
$stored = $envelope->toString(); // safe to store in a text column
assert(str_starts_with($stored, 'gte1.'));
assert($cipher->decrypt($stored, $context) === 'synthetic-refresh-token');

// The context is not stored: another tenant (or purpose) cannot read it, nor can the row be moved.
try {
    $cipher->decrypt($stored, EncryptionContext::for('oauth-refresh-token', 'tenant-other', ['account' => 'account-demo-001']));
    throw new RuntimeException('Cross-tenant decryption must fail.');
} catch (DecryptionFailedException) {
    echo "Cross-tenant read refused\n";
}

// Rotation: a new active key; the old key only decrypts.
$rotatedRing = $ring->rotate(EncryptionKey::generate(KeyId::fromString('2026-q4')));
$rotated = new Cipher($rotatedRing);
assert($rotated->needsRotation($stored));
$fresh = $rotated->rotate($stored, $context);
assert($fresh->keyId->value === '2026-q4');
assert($rotated->decrypt($fresh, $context) === 'synthetic-refresh-token');

// Optional interoperable algorithm, accepted only when explicitly configured.
if (Algorithm::Aes256Gcm->isAvailable()) {
    $both = new Cipher($rotatedRing, Algorithm::XChaCha20Poly1305, [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm]);
    $gcm = (new Cipher($rotatedRing, Algorithm::Aes256Gcm))->encrypt('interop', $context);
    assert($both->decrypt($gcm, $context) === 'interop');
}

echo 'Stored form: ', substr($stored, 0, 12), "...\n";
echo 'Rotated from ', $envelope->keyId->value, ' to ', $fresh->keyId->value, "\n";
echo "Encryption demo passed\n";
