<?php

declare(strict_types=1);

use GouveaTech\Encryption\Cipher;
use GouveaTech\Encryption\EncryptionContext;
use GouveaTech\Encryption\Keyring;
use GouveaTech\Encryption\Tests\Support\Keys;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$mode = '';
$value = '';
$arguments = $_SERVER['argv'] ?? [];
if (is_array($arguments)) {
    $items = array_values($arguments);
    $mode = isset($items[1]) && is_string($items[1]) ? $items[1] : '';
    $value = isset($items[2]) && is_string($items[2]) ? $items[2] : '';
}
$cipher = new Cipher(new Keyring(Keys::active('child-key')));
$context = EncryptionContext::for('process-test', 'acme');

echo $mode === 'encrypt' ? $cipher->encrypt($value, $context)->toString() : $cipher->decrypt($value, $context);
