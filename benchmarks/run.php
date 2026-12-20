<?php

declare(strict_types=1);

use GouveaTech\Encryption\Algorithm;
use GouveaTech\Encryption\Cipher;
use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\KeyId;
use GouveaTech\Encryption\Keyring;

require dirname(__DIR__) . '/vendor/autoload.php';

$iterations = isset($argv[1]) ? filter_var($argv[1], FILTER_VALIDATE_INT) : 2000;
if (!is_int($iterations) || $iterations < 10) {
    fwrite(STDERR, "Usage: php benchmarks/run.php [iterations>=10]\n");
    exit(2);
}

$context = EncryptionContext::for('benchmark', 'tenant-bench');
$sizes = ['64 B' => 64, '4 KiB' => 4096, '1 MiB' => 1048576, '8 MiB' => 8388608];
$results = [];
$time = static function (callable $operation, int $count): float {
    $operation();
    $start = hrtime(true);
    for ($i = 0; $i < $count; ++$i) {
        $operation();
    }

    return round((hrtime(true) - $start) / $count / 1000, 2);
};

foreach (Algorithm::cases() as $algorithm) {
    if (!$algorithm->isAvailable()) {
        continue;
    }
    $ring = new Keyring(EncryptionKey::generate(KeyId::fromString('bench-1')));
    $cipher = new Cipher($ring, $algorithm);
    foreach ($sizes as $label => $size) {
        $plain = random_bytes($size);
        $count = max(3, min($iterations, intdiv(64 * 1024 * 1024, $size)));
        $envelope = $cipher->encrypt($plain, $context);
        $results[$algorithm->name][$label] = [
            'runs' => $count,
            'encrypt_us' => $time(static fn () => $cipher->encrypt($plain, $context), $count),
            'decrypt_us' => $time(static fn () => $cipher->decrypt($envelope, $context), $count),
        ];
    }
    $old = $cipher->encrypt(random_bytes(4096), $context);
    $rotatedCipher = new Cipher($ring->rotate(EncryptionKey::generate(KeyId::fromString('bench-2'))), $algorithm);
    $results[$algorithm->name]['rotate 4 KiB'] = [
        'runs' => $iterations,
        'rotate_us' => $time(static fn () => $rotatedCipher->rotate($old, $context), $iterations),
    ];
}

echo json_encode([
    'php' => PHP_VERSION,
    'os' => PHP_OS_FAMILY,
    'note' => 'Single-machine sample; microseconds per operation including HKDF, nonce generation and envelope handling.',
    'peak_memory_bytes' => memory_get_peak_usage(true),
    'results' => $results,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . PHP_EOL;
