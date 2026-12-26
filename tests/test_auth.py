import base64
import hashlib
import hmac
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import main


class ExtractCredentialsTests(unittest.TestCase):
    mac_key = b"mac-key-" + b"m" * 24
    aes_key = b"aes-key-" + b"a" * 24

    def make_login_plain(self, leading: bytes, trailing: bytes) -> bytes:
        token = base64.b64encode(bytes(range(64)))
        self.assertEqual(len(token), 88)
        self.assertTrue(token.endswith(b"=="))

        inner = b"\x00" * 15 + leading + token + trailing
        inner += b"\x00" * (112 - len(inner))
        self.assertEqual(len(inner), 112)

        iv = b"\x11" * 16
        encryptor = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv)).encryptor()
        cipher = iv + encryptor.update(inner) + encryptor.finalize()
        tag = hmac.new(self.mac_key, cipher, hashlib.sha256).digest()
        outer_token = base64.b64encode(tag + cipher)

        return b"\x00" + outer_token + b"\x00" + self.aes_key + b"\x00" + self.mac_key

    def assert_token_extracted(self, leading: bytes, trailing: bytes) -> None:
        creds = main.extract_credentials(self.make_login_plain(leading, trailing))
        self.assertIsNotNone(creds)
        expected = base64.b64encode(bytes(range(64))).decode("ascii")
        self.assertEqual(creds.token, expected)
        self.assertEqual(creds.aes_key, self.aes_key)
        self.assertEqual(creds.mac_key, self.mac_key)

    def test_token_with_base64_like_neighbours(self) -> None:
        self.assert_token_extracted(b"A", b"jH")
        self.assert_token_extracted(b"/", b"+")

    def test_token_with_non_base64_neighbours(self) -> None:
        self.assert_token_extracted(b"!", b"\x00")


if __name__ == "__main__":
    unittest.main()
