"""
Comprehensive Test Suite for Secure File Encryption & Decryption Tool
Tests:
- Key generation, fingerprints, and serialization
- Password-protected key files
- Password-based authenticated encryption & decryption
- Keyfile-based authenticated encryption & decryption
- Boundary cases: empty files (0 bytes), small files, multi-chunk files (>150 KB)
- Tamper detection: bit-flips in ciphertext, header tampering, truncation, trailing data
- Wrong key / wrong password rejection
- File inspection without decryption
- Secure file shredding
"""

import os
import shutil
import tempfile
import unittest

from crypto_engine import (
    AuthenticationError,
    CryptoEngine,
    InvalidFileFormatError,
)
from key_manager import KeyManagementError, SecureKeyManager
from utils import (
    evaluate_password_strength,
    format_bytes,
    generate_secure_password,
    secure_shred_file,
)


class TestKeyManager(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="sfed_test_keys_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_key_generation(self):
        key = SecureKeyManager.generate_random_key()
        self.assertEqual(len(key), 32)
        fingerprint = SecureKeyManager.get_key_fingerprint(key)
        self.assertEqual(len(fingerprint.split(":")), 32)
        short_id = SecureKeyManager.get_short_key_id(key)
        self.assertEqual(len(short_id), 12)

    def test_base64_roundtrip(self):
        key = SecureKeyManager.generate_random_key()
        b64 = SecureKeyManager.key_to_base64(key)
        restored = SecureKeyManager.base64_to_key(b64)
        self.assertEqual(key, restored)

    def test_plain_key_file_save_and_load(self):
        key = SecureKeyManager.generate_random_key()
        key_path = os.path.join(self.test_dir, "test.key")
        SecureKeyManager.save_key_to_file(key, key_path, description="Test Key")

        loaded_key, meta = SecureKeyManager.load_key_from_file(key_path)
        self.assertEqual(key, loaded_key)
        self.assertEqual(meta["format"], SecureKeyManager.KEY_FILE_MAGIC)
        self.assertFalse(meta["is_encrypted"])

    def test_password_protected_key_file(self):
        key = SecureKeyManager.generate_random_key()
        key_path = os.path.join(self.test_dir, "encrypted.key")
        password = "MasterSuperSecretKeyPass123!"

        SecureKeyManager.save_key_to_file(key, key_path, protect_password=password)

        # Loading with correct password should succeed
        loaded_key, meta = SecureKeyManager.load_key_from_file(key_path, password=password)
        self.assertEqual(key, loaded_key)
        self.assertTrue(meta["is_encrypted"])

        # Loading without password should fail
        with self.assertRaises(KeyManagementError):
            SecureKeyManager.load_key_from_file(key_path, password=None)

        # Loading with wrong password should fail
        with self.assertRaises(KeyManagementError):
            SecureKeyManager.load_key_from_file(key_path, password="WrongPassword999!")

    def test_raw_binary_key_file(self):
        key = SecureKeyManager.generate_random_key()
        key_path = os.path.join(self.test_dir, "raw.bin")
        with open(key_path, "wb") as f:
            f.write(key)

        loaded_key, meta = SecureKeyManager.load_key_from_file(key_path)
        self.assertEqual(key, loaded_key)
        self.assertEqual(meta["format"], "RAW_BINARY")


class TestCryptoEngine(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="sfed_test_crypto_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _create_file(self, filename: str, content: bytes) -> str:
        path = os.path.join(self.test_dir, filename)
        with open(path, "wb") as f:
            f.write(content)
        return path

    def test_password_encryption_roundtrip_small_file(self):
        original_data = b"Hello world! This is a confidential test file."
        src = self._create_file("test.txt", original_data)
        enc = os.path.join(self.test_dir, "test.txt.sfed")
        dec = os.path.join(self.test_dir, "test_dec.txt")

        password = "CorrectHorseBatteryStaple#2026"

        res_enc = CryptoEngine.encrypt_file(src, enc, password=password)
        self.assertEqual(res_enc["status"], "success")
        self.assertTrue(os.path.exists(enc))

        # Inspect without decrypting
        info = CryptoEngine.inspect_file(enc)
        self.assertEqual(info["original_filename"], "test.txt")
        self.assertEqual(info["mode"], "password")
        self.assertEqual(info["total_plaintext_size"], len(original_data))

        res_dec = CryptoEngine.decrypt_file(enc, dec, password=password)
        self.assertEqual(res_dec["status"], "success")

        with open(dec, "rb") as f:
            decrypted_data = f.read()

        self.assertEqual(original_data, decrypted_data)

    def test_empty_file_roundtrip(self):
        src = self._create_file("empty.txt", b"")
        enc = os.path.join(self.test_dir, "empty.sfed")
        dec = os.path.join(self.test_dir, "empty_dec.txt")

        key = SecureKeyManager.generate_random_key()

        CryptoEngine.encrypt_file(src, enc, key=key)
        CryptoEngine.decrypt_file(enc, dec, key=key)

        with open(dec, "rb") as f:
            self.assertEqual(f.read(), b"")

    def test_multi_chunk_encryption_roundtrip(self):
        # 160 KB data (spans across three 64KB chunks: 64KB + 64KB + 32KB)
        original_data = os.urandom(160 * 1024)
        src = self._create_file("large.bin", original_data)
        enc = os.path.join(self.test_dir, "large.sfed")
        dec = os.path.join(self.test_dir, "large_dec.bin")

        key = SecureKeyManager.generate_random_key()

        progress_called = []
        def on_progress(done, total):
            progress_called.append((done, total))

        res_enc = CryptoEngine.encrypt_file(
            src, enc, key=key, chunk_size=64 * 1024, progress_callback=on_progress
        )
        self.assertEqual(res_enc["chunks_count"], 3)
        self.assertTrue(len(progress_called) >= 3)

        CryptoEngine.decrypt_file(enc, dec, key=key)

        with open(dec, "rb") as f:
            self.assertEqual(f.read(), original_data)

    def test_wrong_password_rejection(self):
        src = self._create_file("secret.txt", b"Top secret data")
        enc = os.path.join(self.test_dir, "secret.sfed")
        dec = os.path.join(self.test_dir, "secret_dec.txt")

        CryptoEngine.encrypt_file(src, enc, password="RightPassword123!")

        with self.assertRaises(AuthenticationError):
            CryptoEngine.decrypt_file(enc, dec, password="WrongPassword456!")

        # Verify no corrupt/partial output file remains
        self.assertFalse(os.path.exists(dec))

    def test_wrong_key_rejection(self):
        src = self._create_file("secret2.txt", b"Top secret data 2")
        enc = os.path.join(self.test_dir, "secret2.sfed")
        dec = os.path.join(self.test_dir, "secret2_dec.txt")

        key1 = SecureKeyManager.generate_random_key()
        key2 = SecureKeyManager.generate_random_key()

        CryptoEngine.encrypt_file(src, enc, key=key1)

        with self.assertRaises(AuthenticationError):
            CryptoEngine.decrypt_file(enc, dec, key=key2)

        self.assertFalse(os.path.exists(dec))

    def test_tampering_ciphertext_detected(self):
        src = self._create_file("tamper.txt", b"Sensitive financial records: 1,000,000 USD")
        enc = os.path.join(self.test_dir, "tamper.sfed")
        dec = os.path.join(self.test_dir, "tamper_dec.txt")

        password = "StrongPassword789!"
        CryptoEngine.encrypt_file(src, enc, password=password)

        # Flip a bit in the encrypted payload
        with open(enc, "r+b") as f:
            f.seek(-5, os.SEEK_END)  # In the tag/ciphertext region
            b = f.read(1)[0]
            f.seek(-5, os.SEEK_END)
            f.write(bytes([b ^ 0x01]))  # Flip bit

        with self.assertRaises(AuthenticationError):
            CryptoEngine.decrypt_file(enc, dec, password=password)

    def test_tampering_header_detected(self):
        src = self._create_file("tamper_hdr.txt", b"Important document")
        enc = os.path.join(self.test_dir, "tamper_hdr.sfed")
        dec = os.path.join(self.test_dir, "tamper_hdr_dec.txt")

        password = "StrongPassword789!"
        CryptoEngine.encrypt_file(src, enc, password=password)

        # Alter the salt in the header (bytes 6 to 22)
        with open(enc, "r+b") as f:
            f.seek(10)
            b = f.read(1)[0]
            f.seek(10)
            f.write(bytes([b ^ 0xFF]))

        with self.assertRaises(AuthenticationError):
            CryptoEngine.decrypt_file(enc, dec, password=password)

    def test_tampering_truncation_detected(self):
        src = self._create_file("trunc.txt", b"A" * 1000)
        enc = os.path.join(self.test_dir, "trunc.sfed")
        dec = os.path.join(self.test_dir, "trunc_dec.txt")

        password = "StrongPassword789!"
        CryptoEngine.encrypt_file(src, enc, password=password)

        # Truncate last 20 bytes
        file_size = os.path.getsize(enc)
        with open(enc, "r+b") as f:
            f.truncate(file_size - 20)

        with self.assertRaises(AuthenticationError):
            CryptoEngine.decrypt_file(enc, dec, password=password)

    def test_tampering_trailing_bytes_detected(self):
        src = self._create_file("trail.txt", b"Normal file")
        enc = os.path.join(self.test_dir, "trail.sfed")
        dec = os.path.join(self.test_dir, "trail_dec.txt")

        password = "StrongPassword789!"
        CryptoEngine.encrypt_file(src, enc, password=password)

        # Append malicious payload
        with open(enc, "ab") as f:
            f.write(b"MALICIOUS_TRAILING_DATA")

        with self.assertRaises(AuthenticationError):
            CryptoEngine.decrypt_file(enc, dec, password=password)


class TestUtils(unittest.TestCase):
    def test_password_strength(self):
        score, label, _ = evaluate_password_strength("abc")
        self.assertIn("Weak", label)

        score, label, _ = evaluate_password_strength("Password123!@#Secure99")
        self.assertIn("Strong", label)
        self.assertTrue(score >= 3)

    def test_password_generator(self):
        pwd = generate_secure_password(length=24, include_symbols=True)
        self.assertEqual(len(pwd), 24)
        score, label, _ = evaluate_password_strength(pwd)
        self.assertTrue(score >= 3)

    def test_format_bytes(self):
        self.assertEqual(format_bytes(500), "500 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(1024 * 1024 * 5), "5.00 MB")

    def test_secure_shred_file(self):
        temp_file = tempfile.mktemp(prefix="shred_test_")
        with open(temp_file, "wb") as f:
            f.write(b"Secret data that should be shredded completely.")
        self.assertTrue(os.path.exists(temp_file))

        success = secure_shred_file(temp_file, passes=2)
        self.assertTrue(success)
        self.assertFalse(os.path.exists(temp_file))


if __name__ == "__main__":
    unittest.main()
