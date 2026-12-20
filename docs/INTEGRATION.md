# Integration

## Bootstrapping with any container

```php
$container->singleton(Keyring::class, fn () => new Keyring(
    EncryptionKey::fromBase64(KeyId::fromString($cfg['key_id']), $secrets->get('app-encryption-key')),
));
$container->singleton(Cipher::class, fn () => new Cipher($container->get(Keyring::class)));
```

A `Cipher` is immutable and can be a singleton. No Core provider is shipped: it would only wrap the two lines above. Core's `ConfigRepository` and secret loading stay your decision.

## Tenants and purposes

Build the context from trusted server-side data, never from request input: `EncryptionContext::for('webhook-secret', $tenantContext->id()->canonicalValue(), ['record' => (string) $row->id])`. Include a record id when rows inside one tenant must not be swappable.

## Storing envelopes

Store `Envelope::toString()` in a text column (length about `1.34 × (plaintext + 60)` bytes) or `toBinary()` in a binary column. Index on the **key id** is possible by reading `Envelope::fromString($v)->keyId` in a migration job.

## Rotation job

1. Add the new key as active (`$ring->rotate($new)`), deploy to every node.
2. Batch: for each row, `if ($cipher->needsRotation($v)) { $v = $cipher->rotate($v, $ctx)->toString(); }` and save with a conditional update (compare old value) so concurrent writers win safely.
3. When `needsRotation` is false everywhere, revoke the old key (`$ring->revoke(...)`) and archive it.

## Future integrations (not part of this package)

Storage (encrypted files), Persistence (an encrypted-column cast that supplies tenant and record id), Security (secret-bearing configuration) and Queues (encrypted job payloads) can wrap `Cipher` in their own packages. They must pass a context and keep authorization outside the cipher.
