"""
Core Cryptographic Engine for Secure File Encryption & Decryption
Implements Authenticated Encryption with Associated Data (AEAD) using AES-256-GCM.

Features:
- AES-256-GCM authenticated encryption (confidentiality + integrity + authenticity)
- Cryptographic binding of header metadata, chunk indices, and final chunk flags (preventing reordering, truncation, and tampering)
- Memory-efficient chunked streaming (handles arbitrarily large files with low memory)
- Tamper detection: any modification to ciphertext, nonce, tag, or header raises AuthenticationError
- Support for both Password-derived keys (PBKDF2-HMAC-SHA256) and authorized 256-bit Key Files
- Progress reporting and cancellation support
"""

import os
import struct
import threading
from typing import Callable, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from key_manager import SecureKeyManager


class CryptoEngineError(Exception):
    """Base exception for crypto engine errors."""
    pass


class InvalidFileFormatError(CryptoEngineError):
    """Raised when file does not have valid SFED magic header or structure."""
    pass


class AuthenticationError(CryptoEngineError):
    """
    Raised when decryption authentication fails.
    Indicates unauthorized key, wrong password, or file tampering.
    """
    pass


class CryptoEngine:
    """
    Authenticated File Encryption and Decryption engine.
    """

    MAGIC = b"SFED"
    VERSION = 1
    MODE_PASSWORD = 1
    MODE_KEYFILE = 2
    DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KB per chunk
    NONCE_SIZE = 12  # 96 bits for AES-GCM
    TAG_SIZE = 16    # 128-bit authentication tag

    @classmethod
    def _pack_header(
        cls,
        mode: int,
        salt: bytes,
        iterations: int,
        chunk_size: int,
        original_filename: str,
        total_size: int
    ) -> bytes:
        """Packs header metadata into binary representation."""
        fn_bytes = original_filename.encode("utf-8")
        if len(fn_bytes) > 65535:
            fn_bytes = fn_bytes[:65535]

        # Structure:
        # Magic (4B) + Version (1B) + Mode (1B) + Salt (16B) + Iterations (4B) +
        # ChunkSize (4B) + TotalSize (8B) + FilenameLen (2B) + Filename (variable)
        fmt = f">4sBB16sIIQH{len(fn_bytes)}s"
        return struct.pack(
            fmt,
            cls.MAGIC,
            cls.VERSION,
            mode,
            salt,
            iterations,
            chunk_size,
            total_size,
            len(fn_bytes),
            fn_bytes
        )

    @classmethod
    def _unpack_header(cls, file_obj) -> Tuple[bytes, int, bytes, int, int, int, str]:
        """
        Reads and parses the SFED header from a file object.
        Returns:
            (header_bytes, mode, salt, iterations, chunk_size, total_size, original_filename)
        """
        # Read fixed prefix: 4 + 1 + 1 + 16 + 4 + 4 + 8 + 2 = 40 bytes
        prefix_len = 40
        prefix = file_obj.read(prefix_len)
        if len(prefix) < prefix_len:
            raise InvalidFileFormatError("File is too short to be a valid encrypted SFED file.")

        magic, version, mode, salt, iterations, chunk_size, total_size, fn_len = struct.unpack(
            ">4sBB16sIIQH", prefix
        )

        if magic != cls.MAGIC:
            raise InvalidFileFormatError("Invalid file signature. Not an SFED encrypted file.")

        if version != cls.VERSION:
            raise InvalidFileFormatError(f"Unsupported SFED version: {version}. Expected version {cls.VERSION}.")

        if mode not in (cls.MODE_PASSWORD, cls.MODE_KEYFILE):
            raise InvalidFileFormatError(f"Unknown encryption key mode: {mode}.")

        fn_bytes = file_obj.read(fn_len)
        if len(fn_bytes) < fn_len:
            raise InvalidFileFormatError("Corrupted file header: unexpected EOF while reading original filename.")

        try:
            original_filename = fn_bytes.decode("utf-8")
        except UnicodeDecodeError:
            original_filename = "decrypted_file"

        header_bytes = prefix + fn_bytes
        return header_bytes, mode, salt, iterations, chunk_size, total_size, original_filename

    @classmethod
    def inspect_file(cls, filepath: str) -> dict:
        """
        Safely inspects an encrypted file's header without needing the key.
        Returns metadata dictionary.
        """
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        with open(filepath, "rb") as f:
            header_bytes, mode, salt, iterations, chunk_size, total_size, orig_fn = cls._unpack_header(f)

        return {
            "version": cls.VERSION,
            "mode": "password" if mode == cls.MODE_PASSWORD else "keyfile",
            "mode_code": mode,
            "salt_hex": salt.hex(),
            "iterations": iterations,
            "chunk_size": chunk_size,
            "total_plaintext_size": total_size,
            "original_filename": orig_fn,
            "file_size": os.path.getsize(filepath),
        }

    @classmethod
    def encrypt_file(
        cls,
        source_path: str,
        dest_path: str,
        password: Optional[str] = None,
        key: Optional[bytes] = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        progress_callback: Optional[Callable[[int, int], None]] = None,
        stop_event: Optional[threading.Event] = None
    ) -> dict:
        """
        Encrypts source_path to dest_path using authenticated AES-256-GCM.

        Either password OR key must be provided.
        Returns metadata about the encryption result.
        """
        if not os.path.isfile(source_path):
            raise FileNotFoundError(f"Source file not found: {source_path}")

        if not password and not key:
            raise CryptoEngineError("Must provide either a password or a 256-bit key.")

        total_size = os.path.getsize(source_path)
        orig_filename = os.path.basename(source_path)

        # Determine key and mode
        if password is not None:
            mode = cls.MODE_PASSWORD
            salt = os.urandom(SecureKeyManager.SALT_SIZE_BYTES)
            iterations = SecureKeyManager.DEFAULT_ITERATIONS
            enc_key = SecureKeyManager.derive_key_from_password(password, salt, iterations)
        else:
            mode = cls.MODE_KEYFILE
            salt = b"\x00" * SecureKeyManager.SALT_SIZE_BYTES
            iterations = 0
            if len(key) != SecureKeyManager.KEY_SIZE_BYTES:
                raise CryptoEngineError(f"Key must be exactly {SecureKeyManager.KEY_SIZE_BYTES} bytes.")
            enc_key = key

        aesgcm = AESGCM(enc_key)
        header_bytes = cls._pack_header(
            mode=mode,
            salt=salt,
            iterations=iterations,
            chunk_size=chunk_size,
            original_filename=orig_filename,
            total_size=total_size
        )

        bytes_processed = 0
        chunk_index = 0

        # Use temporary file first to avoid corrupted outputs if interrupted
        temp_dest = dest_path + ".tmp_enc"

        try:
            with open(source_path, "rb") as fin, open(temp_dest, "wb") as fout:
                fout.write(header_bytes)

                # Special case: 0-byte file (empty file)
                if total_size == 0:
                    nonce = os.urandom(cls.NONCE_SIZE)
                    is_last = 1
                    chunk_aad = header_bytes + chunk_index.to_bytes(8, "big") + bytes([is_last])
                    enc_chunk = aesgcm.encrypt(nonce, b"", chunk_aad)

                    # Write: chunk_index (4B) + is_last (1B) + nonce (12B) + enc_len (4B) + enc_chunk
                    chunk_meta = struct.pack(">IB12sI", chunk_index, is_last, nonce, len(enc_chunk))
                    fout.write(chunk_meta)
                    fout.write(enc_chunk)

                    if progress_callback:
                        progress_callback(0, 0)
                else:
                    while True:
                        if stop_event and stop_event.is_set():
                            raise CryptoEngineError("Encryption was cancelled by user.")

                        chunk_data = fin.read(chunk_size)
                        if not chunk_data:
                            break

                        bytes_processed += len(chunk_data)
                        is_last = 1 if bytes_processed >= total_size else 0

                        nonce = os.urandom(cls.NONCE_SIZE)
                        # Cryptographically bind header, index, and last-flag into AAD
                        chunk_aad = header_bytes + chunk_index.to_bytes(8, "big") + bytes([is_last])
                        enc_chunk = aesgcm.encrypt(nonce, chunk_data, chunk_aad)

                        chunk_meta = struct.pack(">IB12sI", chunk_index, is_last, nonce, len(enc_chunk))
                        fout.write(chunk_meta)
                        fout.write(enc_chunk)

                        chunk_index += 1

                        if progress_callback:
                            progress_callback(bytes_processed, total_size)

                        if is_last:
                            break

            # Replace target with finished file
            if os.path.exists(dest_path):
                os.remove(dest_path)
            os.rename(temp_dest, dest_path)

            return {
                "status": "success",
                "source": source_path,
                "destination": dest_path,
                "original_filename": orig_filename,
                "total_plaintext_size": total_size,
                "encrypted_file_size": os.path.getsize(dest_path),
                "mode": "password" if mode == cls.MODE_PASSWORD else "keyfile",
                "chunks_count": chunk_index + (1 if total_size == 0 else 0),
            }

        except Exception:
            if os.path.exists(temp_dest):
                try:
                    os.remove(temp_dest)
                except Exception:
                    pass
            raise

    @classmethod
    def decrypt_file(
        cls,
        source_path: str,
        dest_path: str,
        password: Optional[str] = None,
        key: Optional[bytes] = None,
        progress_callback: Optional[Callable[[int, int], None]] = None,
        stop_event: Optional[threading.Event] = None
    ) -> dict:
        """
        Decrypts source_path to dest_path using authenticated AES-256-GCM.
        Validates authentication tag for every chunk and prevents tampering.

        Raises:
            AuthenticationError: if key/password is invalid or file tampered with.
            InvalidFileFormatError: if file header is invalid.
        """
        if not os.path.isfile(source_path):
            raise FileNotFoundError(f"Encrypted file not found: {source_path}")

        temp_dest = dest_path + ".tmp_dec"

        try:
            with open(source_path, "rb") as fin:
                header_bytes, mode, salt, iterations, chunk_size, total_size, orig_fn = cls._unpack_header(fin)

                # Determine and derive key
                if mode == cls.MODE_PASSWORD:
                    if not password:
                        raise AuthenticationError("This file was encrypted with a password. Please enter the password.")
                    dec_key = SecureKeyManager.derive_key_from_password(password, salt, iterations)
                elif mode == cls.MODE_KEYFILE:
                    if not key:
                        raise AuthenticationError("This file was encrypted with a key file. Please select the authorized key.")
                    if len(key) != SecureKeyManager.KEY_SIZE_BYTES:
                        raise AuthenticationError(f"Provided key must be {SecureKeyManager.KEY_SIZE_BYTES} bytes.")
                    dec_key = key
                else:
                    raise InvalidFileFormatError(f"Unsupported key mode: {mode}")

                aesgcm = AESGCM(dec_key)
                bytes_decrypted = 0
                expected_chunk_index = 0

                with open(temp_dest, "wb") as fout:
                    while True:
                        if stop_event and stop_event.is_set():
                            raise CryptoEngineError("Decryption was cancelled by user.")

                        # Read chunk header: chunk_index (4B) + is_last (1B) + nonce (12B) + enc_len (4B) = 21 bytes
                        meta_bytes = fin.read(21)
                        if not meta_bytes:
                            # Reached EOF without seeing is_last flag
                            raise AuthenticationError("File is truncated or missing final authenticated chunk!")

                        chunk_index, is_last, nonce, enc_len = struct.unpack(">IB12sI", meta_bytes)

                        # Enforce strict chunk sequence to prevent chunk reordering or dropping attacks
                        if chunk_index != expected_chunk_index:
                            raise AuthenticationError(
                                f"Tampering detected! Chunk sequence error (expected chunk #{expected_chunk_index}, found #{chunk_index})."
                            )

                        enc_data = fin.read(enc_len)
                        if len(enc_data) < enc_len:
                            raise AuthenticationError("Tampering or corruption detected: chunk payload was truncated.")

                        chunk_aad = header_bytes + chunk_index.to_bytes(8, "big") + bytes([is_last])

                        try:
                            plaintext = aesgcm.decrypt(nonce, enc_data, chunk_aad)
                        except InvalidTag:
                            raise AuthenticationError(
                                "Authentication failed! Unauthorized key, incorrect password, or file has been tampered with."
                            )

                        fout.write(plaintext)
                        bytes_decrypted += len(plaintext)
                        expected_chunk_index += 1

                        if progress_callback:
                            progress_callback(bytes_decrypted, total_size)

                        if is_last:
                            # Check trailing bytes - if there are any remaining bytes after is_last, file was tampered!
                            trailing = fin.read(1)
                            if trailing:
                                raise AuthenticationError("Tampering detected: unauthorized data appended to file.")
                            break

                # Verify decrypted size matches metadata
                if bytes_decrypted != total_size:
                    raise AuthenticationError(
                        f"Integrity check failed: decrypted size ({bytes_decrypted}) does not match header ({total_size})."
                    )

            # Move verified file to final destination
            if os.path.exists(dest_path):
                os.remove(dest_path)
            os.rename(temp_dest, dest_path)

            return {
                "status": "success",
                "source": source_path,
                "destination": dest_path,
                "original_filename": orig_fn,
                "total_plaintext_size": total_size,
                "chunks_count": expected_chunk_index,
            }

        except Exception:
            if os.path.exists(temp_dest):
                try:
                    os.remove(temp_dest)
                except Exception:
                    pass
            raise


