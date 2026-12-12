#!/usr/bin/env python3
"""Regenerate vectors.json deterministically from the reference core.

Research toy — do not use in production; novel crypto is guilty until
proven innocent.

Usage: python3 scripts/gen_vectors.py
Writes vectors.json at the repository root. All inputs are fixed, so
re-running produces byte-identical output unless the construction
changes (in which case the diff is the point).
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from whisper import encrypt  # noqa: E402

# (name, key, nonce, associated_data, plaintext)
CASES = [
    (
        "empty-plaintext",
        bytes(range(0x00, 0x20)),
        bytes(range(0x00, 0x10)),
        b"header",
        b"",
    ),
    (
        "empty-associated-data",
        bytes([0xFF] * 32),
        bytes(range(0xA0, 0xB0)),
        b"",
        b"hello whisper",
    ),
    (
        "empty-plaintext-and-ad",
        bytes([0x00] * 32),
        bytes([0x00] * 16),
        b"",
        b"",
    ),
    (
        "basic-with-ad",
        bytes(range(0x20, 0x40)),
        bytes(range(0x10, 0x20)),
        b"whisper/v1 test header",
        b"The quick brown fox jumps over the lazy dog",
    ),
    (
        "long-plaintext-over-64-bytes",
        bytes(range(0x40, 0x60)),
        bytes(range(0x20, 0x30)),
        b"long",
        (b"Whisper-1 SIV keystream spans many ChaCha20 blocks. " * 5),
    ),
    (
        "unicode-plaintext-and-ad",
        bytes(range(0x60, 0x80)),
        bytes(range(0x30, 0x40)),
        "entête 🔐".encode("utf-8"),
        "héllo wörld — ünïcode ✓ 🔐".encode("utf-8"),
    ),
    (
        "binary-plaintext-all-byte-values",
        bytes(range(0x80, 0xA0)),
        bytes(range(0x40, 0x50)),
        bytes([0x00, 0xFF, 0x00, 0xFF]),
        bytes(range(256)),
    ),
    (
        "exactly-65-byte-plaintext",
        bytes(range(0xA0, 0xC0)),
        bytes(range(0x50, 0x60)),
        b"boundary",
        bytes(range(65)),
    ),
]


def build_vectors():
    vectors = []
    for name, key, nonce, associated_data, plaintext in CASES:
        blob = encrypt(key, nonce, plaintext, associated_data)
        vectors.append(
            {
                "name": name,
                "key": key.hex(),
                "nonce": nonce.hex(),
                "associated_data": associated_data.hex(),
                "plaintext": plaintext.hex(),
                "blob": blob.hex(),
            }
        )
    return {
        "construction": "Whisper-1",
        "warning": (
            "research toy — do not use in production; "
            "novel crypto is guilty until proven innocent"
        ),
        "blob_layout": "SIV(16) || ciphertext || tag(16)",
        "vectors": vectors,
    }


def main():
    repo_root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    path = os.path.join(repo_root, "vectors.json")
    payload = json.dumps(build_vectors(), indent=2) + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(payload)
    print("wrote %s (%d vectors)" % (os.path.normpath(path), len(CASES)))


if __name__ == "__main__":
    main()
