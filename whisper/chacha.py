"""ChaCha20 block function and keystream (RFC 8439 sections 2.3-2.4).

Research toy — do not use in production; novel crypto is guilty until
proven innocent. (ChaCha20 itself is standard; the Whisper construction
built on it is not.) Pure Python, standard library only, and therefore
neither fast nor constant-time.
"""

import struct

_MASK32 = 0xFFFFFFFF
_CONSTANTS = b"expand 32-byte k"

KEY_LEN = 32
NONCE12_LEN = 12
BLOCK_LEN = 64


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _MASK32


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, nonce12: bytes, counter: int) -> bytes:
    """Return the 64-byte ChaCha20 keystream block (RFC 8439 section 2.3).

    ``key`` is 32 bytes, ``nonce12`` is the 12-byte IETF nonce and
    ``counter`` is the 32-bit block counter.
    """
    if len(key) != KEY_LEN:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce12) != NONCE12_LEN:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    if not 0 <= counter <= _MASK32:
        raise ValueError("ChaCha20 counter must fit in 32 bits")

    initial = list(
        struct.unpack("<4I", _CONSTANTS)
        + struct.unpack("<8I", key)
        + (counter,)
        + struct.unpack("<3I", nonce12)
    )
    state = list(initial)

    # 20 rounds = 10 double rounds (column step, then diagonal step).
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)

    mixed = [(s + i) & _MASK32 for s, i in zip(state, initial)]
    return struct.pack("<16I", *mixed)


def chacha20_xor(key: bytes, nonce12: bytes, initial_counter: int,
                 data: bytes) -> bytes:
    """XOR ``data`` with the ChaCha20 keystream starting at a counter.

    Encryption and decryption are the same operation. Raises
    ``ValueError`` if the data would need a counter past 2**32 - 1.
    """
    if len(key) != KEY_LEN:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce12) != NONCE12_LEN:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    if not 0 <= initial_counter <= _MASK32:
        raise ValueError("ChaCha20 counter must fit in 32 bits")

    out = bytearray(len(data))
    counter = initial_counter
    for offset in range(0, len(data), BLOCK_LEN):
        if counter > _MASK32:
            raise ValueError("ChaCha20 counter overflow")
        block = chacha20_block(key, nonce12, counter)
        chunk = data[offset:offset + BLOCK_LEN]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
        counter += 1
    return bytes(out)
