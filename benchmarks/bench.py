#!/usr/bin/env python3
"""Whisper-1 timing benchmarks.

WARNING: research toy — do not use in production.
Novel crypto is guilty until proven innocent.

Measures the pure-Python reference (labelled slow: it is a clarity-first
reference, not an optimised implementation) against stdlib HMAC-SHA256 /
BLAKE2b primitives. Native AES-256-GCM and ChaCha20-Poly1305 figures in
RESULTS.md come from `openssl speed` on the same machine — Python's
standard library ships no AES-GCM/ChaCha20-Poly1305 AEAD to time directly.

Usage: python3 benchmarks/bench.py
"""
import hashlib
import hmac
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from whisper import decrypt, encrypt  # noqa: E402

SIZES = [64, 1024, 16 * 1024, 64 * 1024]


def bench(fn, size, min_seconds=0.5):
    """Return (ops/sec, MB/sec) using adaptive repetitions, median of 3."""
    rates = []
    for _ in range(3):
        reps = 1
        while True:
            start = time.perf_counter()
            for _ in range(reps):
                fn()
            elapsed = time.perf_counter() - start
            if elapsed >= min_seconds or reps > 1_000_000:
                break
            reps *= 4
        rates.append(reps / elapsed)
    ops = statistics.median(rates)
    return ops, ops * size / 1e6


def main():
    key = bytes(range(32))
    nonce = bytes(range(16))
    print(f"{'operation':<34} {'size':>8} {'ops/sec':>12} {'MB/sec':>10}")
    for size in SIZES:
        pt = os.urandom(size)
        blob = encrypt(key, nonce, pt, b"bench-ad")
        rows = [
            ("whisper encrypt (pure Python)",
             lambda: encrypt(key, nonce, pt, b"bench-ad")),
            ("whisper decrypt (pure Python)",
             lambda: decrypt(key, nonce, blob, b"bench-ad")),
            ("hmac-sha256 (stdlib, native)",
             lambda: hmac.new(key, pt, hashlib.sha256).digest()),
            ("blake2b-256 (stdlib, native)",
             lambda: hashlib.blake2b(pt, digest_size=32, key=key).digest()),
        ]
        for name, fn in rows:
            ops, mbps = bench(fn, size)
            print(f"{name:<34} {size:>8} {ops:>12,.1f} {mbps:>10.2f}")
        print()


if __name__ == "__main__":
    main()
