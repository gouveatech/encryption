# Guide for AI agents and automated tooling

Read `docs/ai/` for task recipes. Rules that must hold in every change:

1. Never implement a cipher, mode, KDF or MAC. Call `Cipher`.
2. Never log, print, serialize or commit key material, plaintext, base64 keys or context values.
3. Always pass an `EncryptionContext` built from trusted server-side values (tenant, purpose, record id). Never from request input.
4. Never catch `DecryptionFailedException` to return a fallback value; surface a generic failure.
5. Never add an unauthenticated algorithm, a silent fallback, or a way to read the algorithm from untrusted data.
6. Use synthetic keys in tests: derive them from a label with `hash('sha256', ..., true)`; never real secrets.
7. Do not change the envelope format within version 1; the golden vector in `tests/ContextAndVectorTest.php` must keep passing. A format change means version 2 with a new prefix.

Public API summary: `docs/API.md`. Security reasoning: `THREAT-MODEL.md`.
