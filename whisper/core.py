"""Whisper-1: SIV-style nonce-misuse-resistant ChaCha20-Poly1305.

WARNING: research toy — do not use in production; novel crypto is
guilty until proven innocent.

Whisper-1 composes standard primitives — ChaCha20 and Poly1305
(RFC 8439) with a domain-separated HMAC-SHA256 key schedule — with two
twists (see CONTRACT.md / SPEC.md):

1. A synthetic IV (SIV) derived from key, nonce, associated data and
   plaintext keys the per-message ChaCha20 stream, so repeating a nonce
   with a different plaintext does not reuse a keystream. Identical
   (key, nonce, AD, plaintext) encrypts deterministically: equality
   leakage, documented honestly.
2. The Poly1305 tag is XOR-masked with an HMAC "echo" bound to
   SIV + nonce + AD, and decryption additionally recomputes and checks
   the SIV. Both checks must pass before any plaintext is released.

Parameters: key 32 bytes, nonce 16 bytes, SIV 16 bytes, tag 16 bytes.
Blob layout: ``SIV || ciphertext || tag`` (the nonce is a parameter,
transmitted/stored by the caller, like other AEADs).

Pure Python, standard library only: slow, and not constant-time beyond
the explicit ``hmac.compare_digest`` checks.
"""

import hashlib
import hmac
import struct

from .chacha import chacha20_block, chacha20_xor
from .poly1305 import poly1305_mac

KEY_LEN = 32
NONCE_LEN = 16
SIV_LEN = 16
TAG_LEN = 16

# Domain-separation labels for the key schedule (CONTRACT.md).
_LABEL_SIV = b"whisper/v1/siv"
_LABEL_ENC = b"whisper/v1/enc"
_LABEL_ECHO = b"whisper/v1/echo"


class InvalidTag(Exception):
    """Authentication failed: wrong key/nonce/AD or tampered blob.

    Raised instead of returning any plaintext.
    """


def _hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def _u64le(value: int) -> bytes:
    return struct.pack("<Q", value)


def _check_key_nonce(key: bytes, nonce: bytes) -> None:
    if len(key) != KEY_LEN:
        raise ValueError("key must be %d bytes" % KEY_LEN)
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be %d bytes" % NONCE_LEN)


def _derive_subkeys(key: bytes):
    return (
        _hmac_sha256(key, _LABEL_SIV),
        _hmac_sha256(key, _LABEL_ENC),
        _hmac_sha256(key, _LABEL_ECHO),
    )


def _compute_siv(k_siv: bytes, nonce: bytes, associated_data: bytes,
                 plaintext: bytes) -> bytes:
    message = (
        b"siv" + nonce
        + _u64le(len(associated_data)) + associated_data
        + _u64le(len(plaintext)) + plaintext
    )
    return _hmac_sha256(k_siv, message)[:SIV_LEN]


def _message_key(k_enc: bytes, siv: bytes, nonce: bytes) -> bytes:
    return _hmac_sha256(k_enc, b"msg" + siv + nonce)


def _echo(k_echo: bytes, siv: bytes, nonce: bytes,
          associated_data: bytes) -> bytes:
    message = (
        b"echo" + siv + nonce
        + _u64le(len(associated_data)) + associated_data
    )
    return _hmac_sha256(k_echo, message)[:TAG_LEN]


def _pad16(data: bytes) -> bytes:
    remainder = len(data) % 16
    if remainder == 0:
        return b""
    return b"\x00" * (16 - remainder)


def _poly_input(associated_data: bytes, ciphertext: bytes) -> bytes:
    """RFC 8439 section 2.8 AEAD Poly1305 input framing."""
    return (
        associated_data + _pad16(associated_data)
        + ciphertext + _pad16(ciphertext)
        + _u64le(len(associated_data))
        + _u64le(len(ciphertext))
    )


def _tag(k_echo: bytes, message_key: bytes, siv: bytes, nonce: bytes,
         associated_data: bytes, ciphertext: bytes) -> bytes:
    # Counter 0 block yields the one-time Poly1305 key (RFC 8439 2.6);
    # message encryption starts at counter 1.
    poly_key = chacha20_block(message_key, siv[:12], 0)[:32]
    raw_tag = poly1305_mac(poly_key, _poly_input(associated_data, ciphertext))
    echo = _echo(k_echo, siv, nonce, associated_data)
    return bytes(a ^ b for a, b in zip(raw_tag, echo))


def encrypt(key: bytes, nonce: bytes, plaintext: bytes,
            associated_data: bytes = b"") -> bytes:
    """Encrypt ``plaintext`` and return the blob ``SIV || CT || tag``.

    Deterministic for identical (key, nonce, AD, plaintext) — that is
    the SIV trade-off and leaks equality. Raises ``ValueError`` for a
    key that is not 32 bytes or a nonce that is not 16 bytes.
    """
    _check_key_nonce(key, nonce)
    plaintext = bytes(plaintext)
    associated_data = bytes(associated_data)

    k_siv, k_enc, k_echo = _derive_subkeys(key)
    siv = _compute_siv(k_siv, nonce, associated_data, plaintext)
    message_key = _message_key(k_enc, siv, nonce)
    ciphertext = chacha20_xor(message_key, siv[:12], 1, plaintext)
    tag = _tag(k_echo, message_key, siv, nonce, associated_data, ciphertext)
    return siv + ciphertext + tag


def decrypt(key: bytes, nonce: bytes, blob: bytes,
            associated_data: bytes = b"") -> bytes:
    """Decrypt a blob produced by :func:`encrypt`.

    Verifies the echo-masked Poly1305 tag AND the recomputed SIV, both
    with constant-time compares. Any failure raises :class:`InvalidTag`
    and no plaintext is returned. Raises ``ValueError`` for a key that
    is not 32 bytes or a nonce that is not 16 bytes; blobs shorter than
    ``SIV_LEN + TAG_LEN`` raise :class:`InvalidTag`.
    """
    _check_key_nonce(key, nonce)
    blob = bytes(blob)
    associated_data = bytes(associated_data)
    if len(blob) < SIV_LEN + TAG_LEN:
        raise InvalidTag("blob too short")

    siv = blob[:SIV_LEN]
    ciphertext = blob[SIV_LEN:-TAG_LEN]
    tag = blob[-TAG_LEN:]

    k_siv, k_enc, k_echo = _derive_subkeys(key)
    message_key = _message_key(k_enc, siv, nonce)

    expected_tag = _tag(k_echo, message_key, siv, nonce,
                        associated_data, ciphertext)
    if not hmac.compare_digest(expected_tag, tag):
        raise InvalidTag("tag verification failed")

    plaintext = chacha20_xor(message_key, siv[:12], 1, ciphertext)

    expected_siv = _compute_siv(k_siv, nonce, associated_data, plaintext)
    if not hmac.compare_digest(expected_siv, siv):
        raise InvalidTag("SIV verification failed")

    return plaintext
