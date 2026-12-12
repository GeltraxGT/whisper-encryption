#!/usr/bin/env python3
"""Nonce-misuse and tamper experiments for Whisper-1.

research toy -- do not use in production; novel crypto is guilty
until proven innocent.

What this demonstrates
----------------------
1. Raw ChaCha20-Poly1305-style key+nonce reuse (the failure mode):
   encrypting two plaintexts under the same key and nonce reuses the
   ChaCha20 keystream, so CT1 XOR CT2 == PT1 XOR PT2 exactly, and
   knowing PT1 recovers PT2.  The raw baseline below is a minimal,
   self-contained ChaCha20 keystream implementation (RFC 8439)
   used *only* for this baseline; it is not Whisper-1 and it is not
   a vendored copy of the Slice A core.

2. Whisper-1 under the same nonce reuse: the SIV (hence the
   per-message key and ChaCha20 nonce) changes with the plaintext,
   so the XOR relation does not hold and the known-plaintext
   recovery fails.  Deterministic equality leakage is also shown
   honestly: identical (key, nonce, AD, PT) gives an identical blob.

3. Tamper sweep: flipping one bit in every byte position of a blob
   (SIV, ciphertext, and tag regions) and in every byte of the AD
   is rejected with InvalidTag in every case.

If the Whisper core (Slice A) has not merged into this branch yet,
the raw-reuse baseline still runs, the Whisper/tamper parts print a
clear SKIPPED message, and the script exits 0.  After integration
it must print PASS for every part and exit 0; any unexpected result
exits 1.

Run from the repository root:

    python3 experiments/misuse.py

Python standard library only.
"""

import os
import struct
import sys

# Make `import whisper` work regardless of the caller's cwd.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BANNER = (
    "research toy -- do not use in production; "
    "novel crypto is guilty until proven innocent."
)

# Fixed, public test values.  Never use fixed keys for real data.
KEY = bytes(range(32))
NONCE16 = bytes(range(16, 32))          # Whisper-1 nonce (16 bytes)
NONCE12 = bytes(range(12))              # raw ChaCha20 nonce (12 bytes)
AD = b"experiment-context"
PT1 = b"attack at dawn!!"               # 16 bytes
PT2 = b"retreat at dusk!"               # 16 bytes, same length as PT1
assert len(PT1) == len(PT2)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# Minimal ChaCha20 (RFC 8439) -- raw-reuse baseline only.
# ---------------------------------------------------------------------------

def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def chacha20_block(key: bytes, nonce12: bytes, counter: int) -> bytes:
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants))
    state += list(struct.unpack("<8I", key))
    state.append(counter & 0xFFFFFFFF)
    state += list(struct.unpack("<3I", nonce12))
    work = list(state)
    for _ in range(10):  # 20 rounds = 10 double rounds
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    out = [(w + s) & 0xFFFFFFFF for w, s in zip(work, state)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce12: bytes, counter: int, data: bytes) -> bytes:
    result = bytearray()
    offset = 0
    while offset < len(data):
        block = chacha20_block(key, nonce12, counter)
        chunk = data[offset:offset + 64]
        result += xor(chunk, block[:len(chunk)])
        offset += len(chunk)
        counter += 1
    return bytes(result)


def raw_encrypt(key: bytes, nonce12: bytes, plaintext: bytes) -> bytes:
    """Raw ChaCha20-Poly1305-style encryption body (RFC 8439 AEAD
    pattern): counter 0 is reserved for the Poly1305 key, encryption
    starts at counter 1.  Only the ciphertext body is needed to show
    keystream reuse; the tag would also be compromised by reuse
    (same one-time Poly1305 key), see docs/CRYPTANALYSIS.md."""
    return chacha20_xor(key, nonce12, 1, plaintext)


# ---------------------------------------------------------------------------
# Experiments
# ---------------------------------------------------------------------------

def experiment_raw_reuse() -> bool:
    print("== 1. Raw ChaCha20-Poly1305-style key+nonce reuse ==")
    # Baseline sanity: RFC 8439 Section 2.3.2 block-function vector,
    # so the leak below is shown with a correct ChaCha20, not a bug.
    block = chacha20_block(bytes(range(32)),
                           bytes.fromhex("000000090000004a00000000"), 1)
    vector_ok = block.hex().startswith("10f1e7e4d13b5915500fdd1fa32071c4")
    print(f"   ChaCha20 baseline matches RFC 8439 vector: {vector_ok}")
    if not vector_ok:
        print("   -> FAIL: baseline ChaCha20 is wrong, results meaningless")
        print()
        return False
    ct1 = raw_encrypt(KEY, NONCE12, PT1)
    ct2 = raw_encrypt(KEY, NONCE12, PT2)  # same key, same nonce: misuse
    print(f"   PT1 = {PT1!r}")
    print(f"   PT2 = {PT2!r}")
    print(f"   CT1 = {ct1.hex()}")
    print(f"   CT2 = {ct2.hex()}")
    leak = xor(ct1, ct2) == xor(PT1, PT2)
    print(f"   CT1 XOR CT2 == PT1 XOR PT2 : {leak}  (keystream reused)")
    recovered = xor(xor(ct2, ct1), PT1)
    print(f"   PT2 recovered from PT1    : {recovered!r} "
          f"(correct: {recovered == PT2})")
    ok = leak and recovered == PT2
    print(f"   -> {'LEAK DEMONSTRATED' if ok else 'UNEXPECTED: no leak?!'}")
    print()
    return ok


def load_core():
    """Return (encrypt, decrypt, InvalidTag) or (None, reason)."""
    try:
        from whisper import InvalidTag, decrypt, encrypt
    except Exception as exc:  # core absent or not yet merged
        return None, f"{type(exc).__name__}: {exc}"
    if not (callable(encrypt) and callable(decrypt)):
        return None, "whisper.encrypt/decrypt are not callable"
    return (encrypt, decrypt, InvalidTag), None


def experiment_whisper_reuse(encrypt, decrypt, InvalidTag) -> bool:
    print("== 2. Whisper-1 under the same nonce reuse ==")
    blob1 = encrypt(KEY, NONCE16, PT1, AD)
    blob2 = encrypt(KEY, NONCE16, PT2, AD)  # same key, same nonce: misuse
    siv1, ct1, tag1 = blob1[:16], blob1[16:-16], blob1[-16:]
    siv2, ct2, tag2 = blob2[:16], blob2[16:-16], blob2[-16:]
    print(f"   SIV1 = {siv1.hex()}")
    print(f"   SIV2 = {siv2.hex()}  (differ: {siv1 != siv2})")
    print(f"   CT1  = {ct1.hex()}")
    print(f"   CT2  = {ct2.hex()}")
    print(f"   tag1 = {tag1.hex()}")
    print(f"   tag2 = {tag2.hex()}  (differ: {tag1 != tag2})")
    leak = xor(ct1, ct2) == xor(PT1, PT2)
    print(f"   CT1 XOR CT2 == PT1 XOR PT2 : {leak}  (must be False)")
    recovered = xor(xor(ct2, ct1), PT1)
    print(f"   'PT2' via raw-reuse attack : {recovered!r} "
          f"(correct: {recovered == PT2}, must be False)")
    roundtrip = (decrypt(KEY, NONCE16, blob1, AD) == PT1
                 and decrypt(KEY, NONCE16, blob2, AD) == PT2)
    print(f"   both blobs decrypt correctly: {roundtrip}")

    # Honest leakage: identical tuple -> identical blob.
    again = encrypt(KEY, NONCE16, PT1, AD)
    print(f"   identical (key,nonce,AD,PT) -> identical blob: "
          f"{again == blob1}  (deterministic equality leakage, by design)")
    # Different AD or nonce -> different blob for the same plaintext.
    other_ad = encrypt(KEY, NONCE16, PT1, b"other-context")
    other_nonce = encrypt(KEY, bytes(16), PT1, AD)
    print(f"   same PT, different AD    -> different blob: {other_ad != blob1}")
    print(f"   same PT, different nonce -> different blob: "
          f"{other_nonce != blob1}")
    ok = (siv1 != siv2 and tag1 != tag2 and not leak
          and recovered != PT2 and roundtrip and again == blob1
          and other_ad != blob1 and other_nonce != blob1)
    print(f"   -> {'PASS: no keystream-reuse leak' if ok else 'FAIL'}")
    print()
    return ok


def experiment_tamper(encrypt, decrypt, InvalidTag) -> bool:
    print("== 3. Tamper sweep (flip one bit in every position) ==")
    pt = b"tamper-evidence test plaintext, 32+ bytes long!!"
    blob = encrypt(KEY, NONCE16, pt, AD)
    regions = [("SIV", 0, 16), ("CT", 16, 16 + len(pt)),
               ("tag", 16 + len(pt), len(blob))]
    total = rejected = 0
    for name, start, end in regions:
        region_total = region_rejected = 0
        for i in range(start, end):
            for mask in (0x01, 0x80):
                mutated = bytearray(blob)
                mutated[i] ^= mask
                total += 1
                region_total += 1
                try:
                    decrypt(KEY, NONCE16, bytes(mutated), AD)
                except InvalidTag:
                    rejected += 1
                    region_rejected += 1
                except Exception as exc:
                    print(f"   {name}[{i}] mask {mask:#04x}: wrong "
                          f"exception {type(exc).__name__}: {exc}")
        print(f"   {name:3s} region: {region_rejected}/{region_total} "
              f"tampered blobs rejected")

    ad_total = ad_rejected = 0
    for i in range(len(AD)):
        mutated_ad = bytearray(AD)
        mutated_ad[i] ^= 0x01
        ad_total += 1
        try:
            decrypt(KEY, NONCE16, blob, bytes(mutated_ad))
        except InvalidTag:
            ad_rejected += 1
    # Wrong key / nonce / truncated / extended blob.
    extras = [
        ("wrong key", lambda: decrypt(bytes(32), NONCE16, blob, AD)),
        ("wrong nonce", lambda: decrypt(KEY, bytes(16), blob, AD)),
        ("empty AD", lambda: decrypt(KEY, NONCE16, blob, b"")),
        ("truncated blob", lambda: decrypt(KEY, NONCE16, blob[:-1], AD)),
        ("extended blob", lambda: decrypt(KEY, NONCE16, blob + b"\x00", AD)),
        ("31-byte blob", lambda: decrypt(KEY, NONCE16, blob[:31], AD)),
    ]
    extra_rejected = 0
    for label, attempt in extras:
        try:
            attempt()
            print(f"   {label}: NOT rejected (FAIL)")
        except InvalidTag:
            extra_rejected += 1
    print(f"   AD flips: {ad_rejected}/{ad_total} rejected; "
          f"wrong key/nonce/AD + truncation/extension: "
          f"{extra_rejected}/{len(extras)} rejected")
    ok = (rejected == total and ad_rejected == ad_total
          and extra_rejected == len(extras))
    print(f"   -> {'PASS: every tamper rejected' if ok else 'FAIL'}")
    print()
    return ok


def main() -> int:
    print(f"Whisper-1 misuse experiments -- {BANNER}")
    print()
    results = [experiment_raw_reuse()]

    core, reason = load_core()
    if core is None:
        print("== 2/3. Whisper-1 experiments: SKIPPED ==")
        print(f"   Whisper core (Slice A) is not available in this branch:")
        print(f"   {reason}")
        print("   This is expected before integration.  After the core")
        print("   merges, re-run:  python3 experiments/misuse.py")
        print("   and parts 2 and 3 must PASS (coordinator verifies).")
        print()
        print("RESULT: raw-reuse leak demonstrated; Whisper parts SKIPPED "
              "(core absent).")
        return 0 if all(results) else 1

    encrypt, decrypt, InvalidTag = core
    results.append(experiment_whisper_reuse(encrypt, decrypt, InvalidTag))
    results.append(experiment_tamper(encrypt, decrypt, InvalidTag))
    if all(results):
        print("RESULT: PASS -- raw reuse leaks, Whisper-1 reuse does not, "
              "every tamper rejected.")
        return 0
    print("RESULT: FAIL -- see above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
