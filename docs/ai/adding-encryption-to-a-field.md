# Recipe: encrypt a stored field

1. Choose a stable, lowercase `purpose` (e.g. `smtp-password`).
2. Build the context in one helper: purpose, tenant id from the trusted tenant context, record id in `associated`.
3. Write: `$cipher->encrypt($value, $ctx)->toString()` into a text column.
4. Read: `$cipher->decrypt($stored, $ctx)`; let `EncryptionException` propagate to the application's error boundary.
5. Test: round trip, wrong tenant fails, wrong record id fails, a flipped character fails.
6. Never index or search by the encrypted value.
