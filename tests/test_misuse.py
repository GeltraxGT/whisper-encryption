"""Nonce-misuse, tamper, and wrong-input tests for Whisper-1.

research toy -- do not use in production; novel crypto is guilty
until proven innocent.

These tests use only the contract API:

    from whisper import encrypt, decrypt, InvalidTag

The core implementation is Slice A and may not be merged into this
branch yet.  Every test is therefore guarded with skipUnless: if
the core is not importable, or whisper.encrypt does not exist yet,
the tests skip with a clear reason instead of failing.  The
coordinator MUST verify at integration that these tests run
unskipped (a green run full of skips proves nothing).

Run from the repository root:

    python3 -m unittest discover -s tests -v
"""

import unittest

try:
    from whisper import InvalidTag, decrypt, encrypt

    CORE_AVAILABLE = callable(encrypt) and callable(decrypt)
    _CORE_REASON = "" if CORE_AVAILABLE else (
        "whisper.encrypt/decrypt exist but are not callable"
    )
except Exception as exc:  # core (Slice A) not merged yet
    encrypt = decrypt = InvalidTag = None
    CORE_AVAILABLE = False
    _CORE_REASON = f"{type(exc).__name__}: {exc}"

SKIP_REASON = (
    "Whisper core (Slice A) not merged yet: whisper.encrypt/decrypt/"
    f"InvalidTag unavailable ({_CORE_REASON}); coordinator verifies "
    "non-skipped at integration"
)

# Fixed, public test values.  Never use fixed keys for real data.
KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))
NONCE = bytes(range(16, 32))
OTHER_NONCE = bytes(16)
AD = b"test-context"
PT1 = b"attack at dawn!!"    # 16 bytes
PT2 = b"retreat at dusk!"    # 16 bytes, same length as PT1


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


@unittest.skipUnless(CORE_AVAILABLE, SKIP_REASON)
class TestNonceMisuse(unittest.TestCase):
    """Repeating a nonce must not reuse the keystream or Poly1305 key."""

    def test_same_nonce_different_plaintext_no_keystream_reuse(self):
        blob1 = encrypt(KEY, NONCE, PT1, AD)
        blob2 = encrypt(KEY, NONCE, PT2, AD)
        siv1, ct1, tag1 = blob1[:16], blob1[16:-16], blob1[-16:]
        siv2, ct2, tag2 = blob2[:16], blob2[16:-16], blob2[-16:]
        self.assertNotEqual(siv1, siv2)
        self.assertNotEqual(tag1, tag2)
        self.assertNotEqual(ct1, ct2)
        # The raw-reuse relation must NOT hold.
        self.assertNotEqual(xor(ct1, ct2), xor(PT1, PT2))
        # Known-plaintext recovery that works against raw reuse fails.
        recovered = xor(xor(ct2, ct1), PT1)
        self.assertNotEqual(recovered, PT2)
        # Both still decrypt correctly under the reused nonce.
        self.assertEqual(decrypt(KEY, NONCE, blob1, AD), PT1)
        self.assertEqual(decrypt(KEY, NONCE, blob2, AD), PT2)

    def test_same_nonce_same_plaintext_is_deterministic(self):
        # Documented equality leakage: identical tuple, identical blob.
        self.assertEqual(encrypt(KEY, NONCE, PT1, AD),
                         encrypt(KEY, NONCE, PT1, AD))

    def test_same_nonce_different_ad_different_blob(self):
        blob1 = encrypt(KEY, NONCE, PT1, AD)
        blob2 = encrypt(KEY, NONCE, PT1, b"other-context")
        self.assertNotEqual(blob1, blob2)
        self.assertNotEqual(blob1[:16], blob2[:16])  # SIV binds AD
        self.assertEqual(decrypt(KEY, NONCE, blob2, b"other-context"), PT1)
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, blob2, AD)

    def test_different_nonce_same_plaintext_different_blob(self):
        blob1 = encrypt(KEY, NONCE, PT1, AD)
        blob2 = encrypt(KEY, OTHER_NONCE, PT1, AD)
        self.assertNotEqual(blob1, blob2)
        self.assertEqual(decrypt(KEY, OTHER_NONCE, blob2, AD), PT1)
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, blob2, AD)

    def test_many_messages_one_nonce_all_distinct_sivs(self):
        blobs = [encrypt(KEY, NONCE, b"message-%03d" % i, AD)
                 for i in range(50)]
        sivs = [blob[:16] for blob in blobs]
        self.assertEqual(len(set(sivs)), 50)
        self.assertEqual(len(set(blobs)), 50)
        for i, blob in enumerate(blobs):
            self.assertEqual(decrypt(KEY, NONCE, blob, AD),
                             b"message-%03d" % i)

    def test_nonce_reuse_empty_and_nonempty_plaintext(self):
        empty = encrypt(KEY, NONCE, b"", AD)
        nonempty = encrypt(KEY, NONCE, PT1, AD)
        self.assertEqual(len(empty), 32)  # SIV || tag, no CT
        self.assertNotEqual(empty[:16], nonempty[:16])
        self.assertEqual(decrypt(KEY, NONCE, empty, AD), b"")
        self.assertEqual(decrypt(KEY, NONCE, nonempty, AD), PT1)

    def test_blob_structure_and_length(self):
        for pt in (b"", b"a", PT1, b"x" * 200):
            blob = encrypt(KEY, NONCE, pt, AD)
            self.assertEqual(len(blob), len(pt) + 32)
            self.assertEqual(decrypt(KEY, NONCE, blob, AD), pt)


@unittest.skipUnless(CORE_AVAILABLE, SKIP_REASON)
class TestTamper(unittest.TestCase):
    """Any flipped bit in SIV, CT, tag, or AD must be rejected."""

    def setUp(self):
        self.pt = b"tamper-evidence test plaintext, 32+ bytes long!!"
        self.blob = encrypt(KEY, NONCE, self.pt, AD)

    def test_flip_every_blob_byte_rejected(self):
        for i in range(len(self.blob)):
            for mask in (0x01, 0x80, 0xFF):
                mutated = bytearray(self.blob)
                mutated[i] ^= mask
                with self.subTest(position=i, mask=mask):
                    with self.assertRaises(InvalidTag):
                        decrypt(KEY, NONCE, bytes(mutated), AD)

    def test_flip_siv_ct_tag_regions_rejected(self):
        regions = {
            "SIV": range(0, 16),
            "CT": range(16, 16 + len(self.pt)),
            "tag": range(16 + len(self.pt), len(self.blob)),
        }
        for name, positions in regions.items():
            for i in (positions.start, positions.stop - 1):
                mutated = bytearray(self.blob)
                mutated[i] ^= 0x01
                with self.subTest(region=name, position=i):
                    with self.assertRaises(InvalidTag):
                        decrypt(KEY, NONCE, bytes(mutated), AD)

    def test_flip_every_ad_byte_rejected(self):
        for i in range(len(AD)):
            mutated_ad = bytearray(AD)
            mutated_ad[i] ^= 0x01
            with self.subTest(ad_position=i):
                with self.assertRaises(InvalidTag):
                    decrypt(KEY, NONCE, self.blob, bytes(mutated_ad))

    def test_truncated_and_extended_blobs_rejected(self):
        bad_blobs = [
            b"",
            self.blob[:16],
            self.blob[:31],
            self.blob[:-1],
            self.blob + b"\x00",
            self.blob + self.blob[:16],
        ]
        for bad in bad_blobs:
            with self.subTest(length=len(bad)):
                with self.assertRaises(InvalidTag):
                    decrypt(KEY, NONCE, bad, AD)

    def test_swapped_siv_and_tag_rejected(self):
        swapped = self.blob[-16:] + self.blob[16:-16] + self.blob[:16]
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, swapped, AD)

    def test_blob_from_other_message_rejected_with_this_ad(self):
        other = encrypt(KEY, NONCE, self.pt, b"other-context")
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, other, AD)


@unittest.skipUnless(CORE_AVAILABLE, SKIP_REASON)
class TestWrongInputs(unittest.TestCase):
    """Wrong key/nonce/AD: InvalidTag.  Wrong lengths: ValueError."""

    def setUp(self):
        self.blob = encrypt(KEY, NONCE, PT1, AD)

    def test_wrong_key_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt(OTHER_KEY, NONCE, self.blob, AD)
        for i in (0, 15, 31):
            bad_key = bytearray(KEY)
            bad_key[i] ^= 0x01
            with self.subTest(key_byte=i):
                with self.assertRaises(InvalidTag):
                    decrypt(bytes(bad_key), NONCE, self.blob, AD)

    def test_wrong_nonce_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt(KEY, OTHER_NONCE, self.blob, AD)
        for i in (0, 8, 15):
            bad_nonce = bytearray(NONCE)
            bad_nonce[i] ^= 0x01
            with self.subTest(nonce_byte=i):
                with self.assertRaises(InvalidTag):
                    decrypt(KEY, bytes(bad_nonce), self.blob, AD)

    def test_wrong_ad_rejected(self):
        for bad_ad in (b"", b"test-contex", b"test-context!",
                       b"TEST-CONTEXT", b"other-context"):
            with self.subTest(ad=bad_ad):
                with self.assertRaises(InvalidTag):
                    decrypt(KEY, NONCE, self.blob, bad_ad)

    def test_default_ad_is_empty_and_distinct(self):
        blob = encrypt(KEY, NONCE, PT1)  # AD defaults to b""
        self.assertEqual(decrypt(KEY, NONCE, blob), PT1)
        self.assertEqual(decrypt(KEY, NONCE, blob, b""), PT1)
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, blob, AD)

    def test_wrong_key_length_value_error(self):
        for bad_key in (b"", KEY[:31], KEY + b"\x00"):
            with self.subTest(length=len(bad_key)):
                with self.assertRaises(ValueError):
                    encrypt(bad_key, NONCE, PT1, AD)
                with self.assertRaises(ValueError):
                    decrypt(bad_key, NONCE, self.blob, AD)

    def test_wrong_nonce_length_value_error(self):
        for bad_nonce in (b"", NONCE[:15], NONCE + b"\x00", NONCE[:12]):
            with self.subTest(length=len(bad_nonce)):
                with self.assertRaises(ValueError):
                    encrypt(KEY, bad_nonce, PT1, AD)
                with self.assertRaises(ValueError):
                    decrypt(KEY, bad_nonce, self.blob, AD)


if __name__ == "__main__":
    unittest.main()
