# Recipe: rotate keys

1. Load the new key from the secret store; `$ring = $ring->rotate($newKey)` (the old key becomes decrypt-only).
2. Deploy to every node before any re-encryption.
3. Re-encrypt in batches with `$cipher->rotate($stored, $ctx)`; skip rows where `needsRotation()` is false; use a conditional update.
4. Verify that no row needs rotation, then `$ring->revoke($oldId)` and remove the old key from the store after archiving it.
5. Test with a keyring containing old and new keys and an envelope written under the old key.
