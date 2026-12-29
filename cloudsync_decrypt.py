#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography"]
# ///
"""Decrypt one file encrypted by Synology Cloud Sync.

Usage: cloudsync_decrypt.py INPUT OUTPUT

Asks for the encryption password, which is never stored or sent anywhere.
OUTPUT is only created once the decrypted data matches the file's checksum.
"""
import base64
import contextlib
import getpass
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

MAGIC = b"__CLOUDSYNC_ENC__"
HEADER = MAGIC + hashlib.md5(MAGIC).hexdigest().encode()
INT, STRING, BYTES, STOP, DICT = 0x01, 0x10, 0x11, 0x40, 0x42


class DecryptError(Exception):
    pass


def read(f, size):
    data = f.read(size)
    if len(data) != size:
        raise DecryptError("The file is truncated: download it again.")
    return data


def read_value(f, kind):
    if kind == INT:
        return int.from_bytes(read(f, read(f, 1)[0]), "big")
    if kind in (STRING, BYTES):
        return read(f, int.from_bytes(read(f, 2), "big"))
    if kind == DICT:
        result = {}
        while (key_kind := read(f, 1)[0]) != STOP:
            if key_kind != STRING:
                raise DecryptError("The file is damaged: invalid key.")
            key = read_value(f, STRING).decode()
            result[key] = read_value(f, read(f, 1)[0])
        return result
    raise DecryptError(f"The file is damaged: unknown data type {kind:#x}.")


def read_records(f):
    """Yield the metadata and data dictionaries that follow the header."""
    while kind := f.read(1):
        if kind[0] != DICT:
            raise DecryptError("The file is damaged: invalid record.")
        yield read_value(f, DICT)


def derive_key(password, salt, rounds):
    """OpenSSL's EVP_BytesToKey with MD5: a 32-byte key and a 16-byte IV."""
    derived = block = b""
    while len(derived) < 48:
        block += password + salt
        for _ in range(rounds):
            block = hashlib.md5(block).digest()
        derived += block
    return derived[:32], derived[32:]


def decryptor(password, salt, rounds):
    key, iv = derive_key(password, salt, rounds)
    return Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()


def matches(salted_hash, value):
    salt = salted_hash[:10]
    return salt + hashlib.md5(salt + value).hexdigest().encode() == salted_hash


def session_decryptor(meta, password):
    """Unlock the file's own random key with the password."""
    if not matches(meta["key1_hash"], password):
        raise DecryptError("Wrong password.")
    aes = decryptor(password, meta["salt"], 1000)
    unpadder = PKCS7(128).unpadder()
    padded = aes.update(base64.b64decode(meta["enc_key1"])) + aes.finalize()
    key = unpadder.update(padded) + unpadder.finalize()
    if not matches(meta["session_key_hash"], key):
        raise DecryptError("The file is damaged: invalid session key.")
    if meta["version"]["major"] > 1:
        key = bytes.fromhex(key.decode())
    return decryptor(key, b"", 1)


def decrypt_stream(src, out, password):
    """Decrypt src into out and verify the checksum stored in the file."""
    if src.read(len(HEADER)) != HEADER:
        raise DecryptError("Not a Cloud Sync encrypted file.")
    meta, aes, lz4, sink = {}, None, None, out
    unpadder = PKCS7(128).unpadder()
    try:
        for record in read_records(src):
            if record["type"] == b"metadata":
                meta.update(record)
                continue
            if aes is None:
                aes = session_decryptor(meta, password)
                if meta.get("compress"):
                    lz4 = subprocess.Popen(
                        ["lz4", "-dcq"], stdin=subprocess.PIPE, stdout=out
                    )
                    sink = lz4.stdin
            sink.write(unpadder.update(aes.update(record["data"])))
        if aes is None:
            raise DecryptError("The file contains no data.")
        sink.write(unpadder.update(aes.finalize()) + unpadder.finalize())
        if lz4:
            lz4.stdin.close()
            if lz4.wait() != 0:
                raise DecryptError("The file is damaged: decompression failed.")
    except (KeyError, ValueError, BrokenPipeError) as error:
        raise DecryptError("The file is damaged or not supported.") from error
    finally:
        if lz4:
            lz4.kill()  # does nothing if it already finished
            lz4.wait()
            with contextlib.suppress(BrokenPipeError):
                lz4.stdin.close()
    out.flush()
    out.seek(0)
    if hashlib.file_digest(out, "md5").hexdigest().encode() != meta.get("file_md5"):
        raise DecryptError("The file is damaged: checksum mismatch.")


def decrypt_file(src_path, dst_path, password):
    if os.path.lexists(dst_path):
        raise DecryptError(f"{dst_path} already exists.")
    if not shutil.which("lz4"):
        raise DecryptError("The lz4 command is not installed.")
    folder = os.path.dirname(os.path.abspath(dst_path))
    with open(src_path, "rb") as src:
        # mkstemp makes the file readable only by its owner.
        fd, partial = tempfile.mkstemp(dir=folder, prefix=".cloudsync-decrypt-")
        try:
            with os.fdopen(fd, "w+b") as out:
                decrypt_stream(src, out, password)
            # Claim the name first: rename would replace a file created meanwhile.
            open(dst_path, "x").close()
            os.rename(partial, dst_path)
        except BaseException:
            os.unlink(partial)
            raise


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip())
    src_path, dst_path = sys.argv[1:]
    try:
        password = getpass.getpass("Cloud Sync encryption password: ").encode()
        decrypt_file(src_path, dst_path, password)
    except (DecryptError, OSError) as error:
        sys.exit(f"Error: {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled.")
    print(f"OK: checksum matches, saved {dst_path}")


if __name__ == "__main__":
    main()
