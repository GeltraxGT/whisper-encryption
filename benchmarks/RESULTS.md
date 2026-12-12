# Whisper-1 benchmark results

> **⚠️ Research toy — do not use in production. Novel crypto is guilty
> until proven innocent.**

Recorded 2026-12-12 on the build VM (AMD EPYC 9D64, shared vCPUs,
Linux x86_64, Python 3.12.3, OpenSSL 3.0.13). Shared-CPU numbers vary
run to run — a repeat run differed by up to ~3× at small sizes — so
read these as orders of magnitude, not precise figures.

Methodology: `benchmarks/bench.py` (adaptive repetitions, median of 3,
≥0.5 s per measurement) for Whisper and stdlib primitives. Python's
standard library ships no AES-GCM / ChaCha20-Poly1305 AEAD, so native
comparison figures are `openssl speed -evp aes-256-gcm` and
`openssl speed -evp chacha20-poly1305` on the same machine (values
below converted from openssl's 1000s-of-bytes/sec).

## Pure-Python reference (clarity-first, labelled slow)

| Operation | 64 B | 1 KiB | 16 KiB | 64 KiB |
| --- | ---: | ---: | ---: | ---: |
| Whisper encrypt | 364 ops/s · 0.02 MB/s | 67 ops/s · 0.07 MB/s | 6.7 ops/s · 0.11 MB/s | 1.0 ops/s · 0.06 MB/s |
| Whisper decrypt | 644 ops/s · 0.04 MB/s | 109 ops/s · 0.11 MB/s | 6.4 ops/s · 0.10 MB/s | 0.7 ops/s · 0.04 MB/s |
| HMAC-SHA256 (native) | 73k ops/s · 4.7 MB/s | 55k ops/s · 56 MB/s | 11.6k ops/s · 190 MB/s | 2.5k ops/s · 165 MB/s |
| BLAKE2b-256 keyed (native) | 106k ops/s · 6.8 MB/s | 28k ops/s · 29 MB/s | 3.9k ops/s · 63 MB/s | 1.1k ops/s · 73 MB/s |

The reference is ~0.1 MB/s because ChaCha20 and Poly1305 are written
in plain Python for readability (and leak timing — see
[CRYPTANALYSIS.md](../docs/CRYPTANALYSIS.md)). It is a specification
you can read, not an implementation you should ship.

## Native AEADs (OpenSSL, same machine)

| Cipher | 64 B | 1 KiB | 16 KiB |
| --- | ---: | ---: | ---: |
| AES-256-GCM | 936 MB/s | 2,800 MB/s | 4,768 MB/s |
| ChaCha20-Poly1305 | 233 MB/s | 1,615 MB/s | 1,814 MB/s |

That is roughly **four orders of magnitude** faster than the pure-Python
Whisper reference. A native Whisper implementation would be dominated
by its ChaCha20-Poly1305 core plus four HMAC-SHA256 evaluations per
message (schedule is cacheable per key; SIV + per-message key + echo
are per message), so expect somewhat below ChaCha20-Poly1305 speed at
small sizes, converging at large sizes — an estimate, not a measurement.
The SIV pass also requires hashing the plaintext before encrypting,
so Whisper is inherently two-pass over the data.

## Misuse experiment results (recorded 2026-12-12)

`python3 experiments/misuse.py` → **PASS**:

- Raw ChaCha20-Poly1305-style key+nonce reuse: `CT1 XOR CT2 ==
  PT1 XOR PT2` — full second plaintext recovered from the first.
  **Leak demonstrated.**
- Whisper-1 under identical nonce reuse: SIVs differ, XOR relation
  false, known-plaintext recovery fails, both blobs decrypt.
  Deterministic equality for identical (key, nonce, AD, PT) shown
  honestly — that leakage is by design.
- Tamper sweep: bit flips at every position rejected — SIV 32/32,
  CT 96/96, tag 32/32, AD 18/18, wrong key/nonce/AD +
  truncation/extension 6/6.
