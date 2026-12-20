# Recipe: test code that uses encryption

- Build keys with `EncryptionKey::active(KeyId::fromString('test'), hash('sha256', 'label', true))`.
- To test failure paths inject a `RandomBytesInterface` that throws or returns short data.
- Assert that exceptions and logs contain neither the plaintext nor the key (see `tests/CipherTest.php`).
- Do not assert on ciphertext bytes (nonces are random); assert round trips and failures. The golden vector exists only to freeze the format.
