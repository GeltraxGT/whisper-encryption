# Whisper Encryption

> **⚠️ Research toy — do not use in production. Novel crypto is guilty
> until proven innocent.**

A new authenticated-encryption construction as a research example:
SIV-style nonce-misuse-resistant ChaCha20-Poly1305 with a
domain-separated HMAC-SHA256 key schedule and an echo-masked tag.
See [CONTRACT.md](CONTRACT.md) for the design under construction;
full README, SPEC and benchmarks land with integration.

Crazy Concepts "Future Stack" — what if we designed the next primitive
ourselves, honestly, and then attacked it?

MIT licence.
