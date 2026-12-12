"""Poly1305 one-time authenticator (RFC 8439 section 2.5).

Research toy — do not use in production; novel crypto is guilty until
proven innocent. (Poly1305 itself is standard; the Whisper construction
built on it is not.) Pure Python, standard library only, and therefore
neither fast nor constant-time. The one-time key must never be reused
for two different messages.
"""

KEY_LEN = 32
TAG_LEN = 16

_P = (1 << 130) - 5
_R_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def poly1305_mac(key: bytes, message: bytes) -> bytes:
    """Return the 16-byte Poly1305 tag of ``message`` under a 32-byte key."""
    if len(key) != KEY_LEN:
        raise ValueError("Poly1305 key must be 32 bytes")

    r = int.from_bytes(key[:16], "little") & _R_CLAMP
    s = int.from_bytes(key[16:], "little")

    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        # Append the implicit 1 byte after each block (RFC 8439 2.5.1).
        n = int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % _P

    tag = (acc + s) % (1 << 128)
    return tag.to_bytes(TAG_LEN, "little")
