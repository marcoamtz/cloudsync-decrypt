# SPDX-License-Identifier: GPL-3.0-only
"""Run with: python3 -m unittest"""
import base64
import hashlib
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

import cloudsync_decrypt as cs

PASSWORD = "correct horse ñ".encode()
PLAIN = os.urandom(150_000) + b"text " * 50_000


def pack(value):
    if isinstance(value, dict):
        body = b"".join(pack(k) + pack(v) for k, v in value.items())
        return bytes([cs.DICT]) + body + bytes([cs.STOP])
    if isinstance(value, int):
        return bytes([cs.INT, 1, value])
    kind = cs.BYTES if isinstance(value, bytes) else cs.STRING
    data = value if isinstance(value, bytes) else value.encode()
    return bytes([kind]) + len(data).to_bytes(2, "big") + data


def encrypt(data, password, salt, rounds):
    key, iv = cs.derive_key(password, salt, rounds)
    padder = PKCS7(128).padder()
    aes = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return aes.update(padder.update(data) + padder.finalize()) + aes.finalize()


def salted_hash(value):
    salt = b"abcdefghij"
    return (salt + hashlib.md5(salt + value).hexdigest().encode()).decode()


def make_file(plain=PLAIN, major=3, compress=1, md5=None):
    session = os.urandom(32).hex().upper().encode()
    key = bytes.fromhex(session.decode()) if major > 1 else session
    body = plain
    if compress:
        body = subprocess.run(
            ["lz4", "-cq", "-BD"], input=plain, stdout=subprocess.PIPE, check=True
        ).stdout
    body = encrypt(body, key, b"", 1)
    records = [{
        "type": "metadata", "compress": compress, "encrypt": 1, "digest": "md5",
        "salt": "saltsalt", "key1_hash": salted_hash(PASSWORD),
        "enc_key1": base64.b64encode(
            encrypt(session, PASSWORD, b"saltsalt", 1000)).decode(),
        "session_key_hash": salted_hash(session),
        "version": {"major": major, "minor": 0},
    }]
    records += [{"type": "data", "data": body[i:i + 8192]}
                for i in range(0, len(body), 8192)]
    records.append({"type": "metadata",
                    "file_md5": md5 or hashlib.md5(plain).hexdigest()})
    return cs.HEADER + b"".join(map(pack, records))


class DecryptTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.src = os.path.join(self.folder, "in")
        self.dst = os.path.join(self.folder, "out")

    def decrypt(self, content, password=PASSWORD):
        with open(self.src, "wb") as f:
            f.write(content)
        cs.decrypt_file(self.src, self.dst, password)
        with open(self.dst, "rb") as f:
            return f.read()

    def assert_fails(self, message, content, password=PASSWORD):
        with self.assertRaisesRegex(cs.DecryptError, message):
            self.decrypt(content, password)
        self.assertEqual(os.listdir(self.folder), ["in"])  # nothing left behind

    def test_key_derivation_matches_documented_example(self):
        key, iv = cs.derive_key(b"synocrypto", b"hnEnPWyu", 1000)
        self.assertEqual(key.hex(), "29a63e045f53f7a1dbae700050bbb4a9"
                                    "0836d1e5c42167b79efcf09015ab4eca")
        self.assertEqual(iv.hex(), "0b18273c8a0231910d7f771ef33196d2")

    def test_decrypts(self):
        self.assertEqual(self.decrypt(make_file()), PLAIN)
        self.assertEqual(os.stat(self.dst).st_mode & 0o777, 0o600)

    def test_decrypts_version_1(self):
        self.assertEqual(self.decrypt(make_file(major=1)), PLAIN)

    def test_decrypts_uncompressed(self):
        self.assertEqual(self.decrypt(make_file(compress=0)), PLAIN)

    def test_decrypts_empty_content(self):
        self.assertEqual(self.decrypt(make_file(plain=b"")), b"")

    def test_wrong_password(self):
        self.assert_fails("Wrong password", make_file(), b"nope")

    def test_other_file(self):
        self.assert_fails("Not a Cloud Sync", b"hello")

    def test_truncated(self):
        content = make_file()
        self.assert_fails("truncated", content[:len(content) // 2])

    def test_missing_checksum(self):
        content = make_file()
        self.assert_fails("checksum", content[:content.rindex(b"\x42\x10\x00\x04type")])

    def test_checksum_mismatch(self):
        self.assert_fails("checksum", make_file(md5="0" * 32))

    def test_corrupted_data(self):
        content = bytearray(make_file())
        middle = len(content) // 2
        content[middle:middle + 64] = bytes(64)
        self.assert_fails("damaged", bytes(content))

    def test_never_overwrites(self):
        with open(self.dst, "w") as f:
            f.write("keep")
        with self.assertRaisesRegex(cs.DecryptError, "already exists"):
            self.decrypt(make_file())
        with open(self.dst) as f:
            self.assertEqual(f.read(), "keep")

    def test_never_overwrites_file_created_during_decryption(self):
        decrypt_stream = cs.decrypt_stream

        def decrypt_then_create_output(*args):
            decrypt_stream(*args)
            with open(self.dst, "w") as f:
                f.write("keep")

        with mock.patch.object(cs, "decrypt_stream", decrypt_then_create_output):
            with self.assertRaises(FileExistsError):
                self.decrypt(make_file())
        with open(self.dst) as f:
            self.assertEqual(f.read(), "keep")
        self.assertEqual(sorted(os.listdir(self.folder)), ["in", "out"])


if __name__ == "__main__":
    unittest.main()
