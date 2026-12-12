"""Whisper Encryption — research toy AEAD construction (Whisper-1).

WARNING: research toy — do not use in production; novel crypto is
guilty until proven innocent.

SIV-style nonce-misuse-resistant ChaCha20-Poly1305 with a
domain-separated HMAC-SHA256 key schedule and an echo-masked tag.
See CONTRACT.md for the binding design. Python standard library only.
"""

from .core import (
    KEY_LEN,
    NONCE_LEN,
    SIV_LEN,
    TAG_LEN,
    InvalidTag,
    decrypt,
    encrypt,
)

__all__ = [
    "KEY_LEN",
    "NONCE_LEN",
    "SIV_LEN",
    "TAG_LEN",
    "InvalidTag",
    "decrypt",
    "encrypt",
]
