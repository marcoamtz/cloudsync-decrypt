# cloudsync-decrypt

Decrypt files that Synology Cloud Sync encrypted, on macOS or Linux, without a
Synology NAS. One short Python script that you can read before trusting it with
your password.

Synology's own decryption tool has no macOS version. This is an unofficial
project, not made or supported by Synology.

## Install

You need the `lz4` command, plus [uv](https://docs.astral.sh/uv/) or Python 3.11+
with the `cryptography` package.

```bash
brew install lz4 uv        # macOS
sudo apt install lz4       # Debian/Ubuntu; install uv or python3-cryptography too

curl -fLO https://github.com/marcoamtz/cloudsync-decrypt/releases/latest/download/cloudsync_decrypt.py
```

## Use

```bash
uv run cloudsync_decrypt.py encrypted-file decrypted-file
# or, with cryptography already installed:
python3 cloudsync_decrypt.py encrypted-file decrypted-file
```

It asks for the encryption password you set in Cloud Sync. Success looks like this:

```
OK: checksum matches, saved decrypted-file
```

- The output is only created after it matches the checksum stored in the
  encrypted file. A failed run leaves nothing behind.
- It never overwrites an existing file.
- The output is readable only by you.
- The password is not stored or sent anywhere.

## Limits

- One file at a time.
- Password only: the key file that Cloud Sync offers is not supported.
- Not tested on Windows, where Synology's own tool works.

The decryption code was checked in December 2026 against a real 600 MB file that
Cloud Sync had uploaded to Backblaze B2. Try it on one of your own files before you
need it.

## Tests

```bash
python3 -m unittest -v
```

## Credits

The file format was worked out by [@marnix](https://github.com/marnix/synology-decrypt)
and documented by [@maxlaverse](https://github.com/maxlaverse/synocrypto/blob/main/ENCRYPTION.md).

## License

[GPL-3.0](LICENSE)
