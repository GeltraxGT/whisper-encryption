"""vectors.json must match the reference implementation exactly.

Research toy — do not use in production; novel crypto is guilty until
proven innocent.
"""

import json
import os
import unittest

from whisper import decrypt, encrypt

VECTORS_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "vectors.json"
)


class TestVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VECTORS_PATH, encoding="utf-8") as handle:
            cls.payload = json.load(handle)
        cls.vectors = cls.payload["vectors"]

    def test_at_least_six_vectors_with_required_coverage(self):
        self.assertGreaterEqual(len(self.vectors), 6)
        plaintexts = [bytes.fromhex(v["plaintext"]) for v in self.vectors]
        ads = [bytes.fromhex(v["associated_data"]) for v in self.vectors]
        self.assertTrue(any(len(pt) == 0 for pt in plaintexts), "empty PT")
        self.assertTrue(any(len(ad) == 0 for ad in ads), "empty AD")
        self.assertTrue(any(len(pt) > 64 for pt in plaintexts), "PT > 64B")
        self.assertTrue(
            any(any(byte > 127 for byte in pt) for pt in plaintexts),
            "unicode / non-ASCII PT",
        )

    def test_vectors_encrypt_and_decrypt(self):
        for vector in self.vectors:
            with self.subTest(name=vector["name"]):
                key = bytes.fromhex(vector["key"])
                nonce = bytes.fromhex(vector["nonce"])
                associated_data = bytes.fromhex(vector["associated_data"])
                plaintext = bytes.fromhex(vector["plaintext"])
                blob = bytes.fromhex(vector["blob"])
                self.assertEqual(len(key), 32)
                self.assertEqual(len(nonce), 16)
                self.assertEqual(len(blob), 16 + len(plaintext) + 16)
                self.assertEqual(
                    encrypt(key, nonce, plaintext, associated_data), blob
                )
                self.assertEqual(
                    decrypt(key, nonce, blob, associated_data), plaintext
                )


if __name__ == "__main__":
    unittest.main()
