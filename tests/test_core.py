"""Core tests for Whisper-1.

Research toy — do not use in production; novel crypto is guilty until
proven innocent.
"""

import unittest

import whisper
from whisper import InvalidTag, decrypt, encrypt
from whisper.chacha import chacha20_block, chacha20_xor
from whisper.core import _poly_input
from whisper.poly1305 import poly1305_mac

KEY = bytes(range(32))
NONCE = bytes(range(16))
AD = b"test header"
PT = b"attack at dawn"


def flip(data: bytes, index: int) -> bytes:
    mutated = bytearray(data)
    mutated[index] ^= 0x01
    return bytes(mutated)


class TestRFC8439Primitives(unittest.TestCase):
    def test_chacha20_block_vector_section_2_3_2(self):
        block = chacha20_block(
            bytes(range(32)),
            bytes.fromhex("000000090000004a00000000"),
            counter=1,
        )
        self.assertEqual(
            block.hex(),
            "10f1e7e4d13b5915500fdd1fa32071c4"
            "c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2"
            "b5129cd1de164eb9cbd083e8a2503c4e",
        )

    def test_chacha20_encryption_vector_section_2_4_2(self):
        plaintext = (
            b"Ladies and Gentlemen of the class of '99: If I could "
            b"offer you only one tip for the future, sunscreen would "
            b"be it."
        )
        ciphertext = chacha20_xor(
            bytes(range(32)),
            bytes.fromhex("000000000000004a00000000"),
            initial_counter=1,
            data=plaintext,
        )
        self.assertEqual(
            ciphertext.hex(),
            "6e2e359a2568f98041ba0728dd0d6981"
            "e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b357"
            "1639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e"
            "52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42"
            "874d",
        )
        # Decryption is the same XOR.
        self.assertEqual(
            chacha20_xor(
                bytes(range(32)),
                bytes.fromhex("000000000000004a00000000"),
                initial_counter=1,
                data=ciphertext,
            ),
            plaintext,
        )

    def test_poly1305_vector_section_2_5_2(self):
        tag = poly1305_mac(
            bytes.fromhex(
                "85d6be7857556d337f4452fe42d506a8"
                "0103808afb0db2fd4abff6af4149f51b"
            ),
            b"Cryptographic Forum Research Group",
        )
        self.assertEqual(tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")

    def test_chacha20_poly1305_aead_vector_section_2_8_2(self):
        """Rebuild the RFC AEAD from our primitives and check CT + tag."""
        key = bytes(range(0x80, 0xA0))
        nonce12 = bytes.fromhex("070000004041424344454647")
        associated_data = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plaintext = (
            b"Ladies and Gentlemen of the class of '99: If I could "
            b"offer you only one tip for the future, sunscreen would "
            b"be it."
        )
        poly_key = chacha20_block(key, nonce12, counter=0)[:32]
        ciphertext = chacha20_xor(key, nonce12, 1, plaintext)
        tag = poly1305_mac(poly_key, _poly_input(associated_data, ciphertext))
        self.assertEqual(
            ciphertext.hex(),
            "d31a8d34648e60db7b86afbc53ef7ec2"
            "a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b"
            "1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58"
            "fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b"
            "6116",
        )
        self.assertEqual(tag.hex(), "1ae10b594f09e26a7e902ecbd0600691")

    def test_primitive_bad_lengths(self):
        with self.assertRaises(ValueError):
            chacha20_block(b"short", bytes(12), 0)
        with self.assertRaises(ValueError):
            chacha20_block(bytes(32), b"short", 0)
        with self.assertRaises(ValueError):
            chacha20_block(bytes(32), bytes(12), -1)
        with self.assertRaises(ValueError):
            chacha20_block(bytes(32), bytes(12), 1 << 32)
        with self.assertRaises(ValueError):
            poly1305_mac(b"short", b"message")


class TestWhisperRoundTrip(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(
            (whisper.KEY_LEN, whisper.NONCE_LEN,
             whisper.SIV_LEN, whisper.TAG_LEN),
            (32, 16, 16, 16),
        )

    def test_round_trip_cases(self):
        cases = [
            (b"", b""),
            (b"", AD),
            (PT, b""),
            (PT, AD),
            (b"a" * 63, AD),
            (b"a" * 64, AD),
            (b"a" * 65, AD),
            (bytes(range(256)) * 4, bytes(range(256))),
            ("héllo wörld — ünïcode ✓ 🔐".encode("utf-8"),
             "entête".encode("utf-8")),
            (b"x" * 10000, b"long plaintext"),
        ]
        for plaintext, associated_data in cases:
            with self.subTest(pt_len=len(plaintext), ad_len=len(associated_data)):
                blob = encrypt(KEY, NONCE, plaintext, associated_data)
                self.assertEqual(
                    len(blob),
                    whisper.SIV_LEN + len(plaintext) + whisper.TAG_LEN,
                )
                self.assertEqual(
                    decrypt(KEY, NONCE, blob, associated_data), plaintext
                )

    def test_default_associated_data(self):
        blob = encrypt(KEY, NONCE, PT)
        self.assertEqual(decrypt(KEY, NONCE, blob), PT)
        self.assertEqual(decrypt(KEY, NONCE, blob, b""), PT)

    def test_deterministic_equality_leakage(self):
        # Documented SIV trade-off: identical inputs -> identical blob.
        self.assertEqual(
            encrypt(KEY, NONCE, PT, AD), encrypt(KEY, NONCE, PT, AD)
        )

    def test_nonce_reuse_different_plaintext_different_siv_and_keystream(self):
        pt1 = b"A" * 64
        pt2 = b"B" * 64
        blob1 = encrypt(KEY, NONCE, pt1, AD)
        blob2 = encrypt(KEY, NONCE, pt2, AD)
        siv1, ct1 = blob1[:16], blob1[16:-16]
        siv2, ct2 = blob2[:16], blob2[16:-16]
        self.assertNotEqual(siv1, siv2)
        # Recover each keystream as CT XOR PT; nonce reuse must not
        # reuse the keystream (unlike raw ChaCha20-Poly1305).
        ks1 = bytes(a ^ b for a, b in zip(ct1, pt1))
        ks2 = bytes(a ^ b for a, b in zip(ct2, pt2))
        self.assertNotEqual(ks1, ks2)
        # And CT1 XOR CT2 must not equal PT1 XOR PT2 (the classic leak).
        self.assertNotEqual(
            bytes(a ^ b for a, b in zip(ct1, ct2)),
            bytes(a ^ b for a, b in zip(pt1, pt2)),
        )

    def test_different_ad_or_nonce_changes_blob(self):
        base = encrypt(KEY, NONCE, PT, AD)
        self.assertNotEqual(base, encrypt(KEY, NONCE, PT, b"other ad"))
        self.assertNotEqual(base, encrypt(KEY, flip(NONCE, 0), PT, AD))


class TestWhisperTamper(unittest.TestCase):
    def setUp(self):
        self.blob = encrypt(KEY, NONCE, PT, AD)

    def test_tamper_siv_rejected(self):
        for index in (0, 15):
            with self.assertRaises(InvalidTag):
                decrypt(KEY, NONCE, flip(self.blob, index), AD)

    def test_tamper_ciphertext_rejected(self):
        for index in (16, len(self.blob) - 17):
            with self.assertRaises(InvalidTag):
                decrypt(KEY, NONCE, flip(self.blob, index), AD)

    def test_tamper_tag_rejected(self):
        for index in (len(self.blob) - 16, len(self.blob) - 1):
            with self.assertRaises(InvalidTag):
                decrypt(KEY, NONCE, flip(self.blob, index), AD)

    def test_every_byte_flip_rejected(self):
        for index in range(len(self.blob)):
            with self.subTest(index=index):
                with self.assertRaises(InvalidTag):
                    decrypt(KEY, NONCE, flip(self.blob, index), AD)

    def test_wrong_associated_data_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, self.blob, b"wrong header")
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, self.blob, b"")

    def test_wrong_key_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt(flip(KEY, 0), NONCE, self.blob, AD)

    def test_wrong_nonce_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt(KEY, flip(NONCE, 0), self.blob, AD)

    def test_truncated_and_extended_blob_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, self.blob[:-1], AD)
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, self.blob + b"\x00", AD)

    def test_short_blob_invalid_tag(self):
        for length in (0, 1, 15, 16, 31):
            with self.subTest(length=length):
                with self.assertRaises(InvalidTag):
                    decrypt(KEY, NONCE, bytes(length), AD)
        # Exactly SIV||tag (empty plaintext) is structurally valid input
        # to attempt, but a zero blob must still fail authentication.
        with self.assertRaises(InvalidTag):
            decrypt(KEY, NONCE, bytes(32), AD)


class TestWhisperBadLengths(unittest.TestCase):
    def test_bad_key_length_value_error(self):
        for bad_key in (b"", bytes(16), bytes(31), bytes(33)):
            with self.subTest(length=len(bad_key)):
                with self.assertRaises(ValueError):
                    encrypt(bad_key, NONCE, PT, AD)
                with self.assertRaises(ValueError):
                    decrypt(bad_key, NONCE, bytes(32), AD)

    def test_bad_nonce_length_value_error(self):
        for bad_nonce in (b"", bytes(12), bytes(15), bytes(17)):
            with self.subTest(length=len(bad_nonce)):
                with self.assertRaises(ValueError):
                    encrypt(KEY, bad_nonce, PT, AD)
                with self.assertRaises(ValueError):
                    decrypt(KEY, bad_nonce, bytes(32), AD)


if __name__ == "__main__":
    unittest.main()
