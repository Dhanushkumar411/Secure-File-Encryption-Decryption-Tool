"""
Secure Key Management Module for File Encryption & Decryption
Handles:
- Cryptographically secure 256-bit key generation
- OWASP-compliant key derivation from passwords (PBKDF2-HMAC-SHA256, 600,000 iterations)
- Key serialization, export, import, and verification
- Optional password-protected key file storage
"""

import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class KeyManagementError(Exception):
    """Raised when key generation, validation, or loading fails."""
    pass


class SecureKeyManager:
    """Provides complete lifecycle management for 256-bit cryptographic keys."""

    KEY_SIZE_BYTES = 32  # 256-bit key
    SALT_SIZE_BYTES = 16  # 128-bit salt
    DEFAULT_ITERATIONS = 600_000  # OWASP recommendation for PBKDF2-HMAC-SHA256
    KEY_FILE_MAGIC = "SFED-KEYFILE-V1"

    @classmethod
    def generate_random_key(cls) -> bytes:
        """Generates a cryptographically strong 256-bit (32 bytes) random key."""
        return secrets.token_bytes(cls.KEY_SIZE_BYTES)

    @classmethod
    def derive_key_from_password(
        cls,
        password: str,
        salt: bytes,
        iterations: int = DEFAULT_ITERATIONS
    ) -> bytes:
        """
        Derives a 256-bit key from a user password using PBKDF2-HMAC-SHA256.
        """
        if not password:
            raise KeyManagementError("Password cannot be empty.")
        if len(salt) < 16:
            raise KeyManagementError("Salt must be at least 16 bytes.")

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=cls.KEY_SIZE_BYTES,
            salt=salt,
            iterations=iterations,
        )
        return kdf.derive(password.encode("utf-8"))

    @staticmethod
    def get_key_fingerprint(key: bytes) -> str:
        """
        Returns a formatted SHA-256 fingerprint of the key:
        e.g. '3A:8F:B1:02:...'
        """
        digest = hashlib.sha256(key).hexdigest().upper()
        return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))

    @staticmethod
    def get_short_key_id(key: bytes) -> str:
        """Returns short 12-char fingerprint for key identification."""
        return hashlib.sha256(key).hexdigest()[:12].upper()

    @staticmethod
    def key_to_base64(key: bytes) -> str:
        """Encodes raw key bytes to standard base64 string."""
        return base64.b64encode(key).decode("ascii")

    @classmethod
    def base64_to_key(cls, b64_key: str) -> bytes:
        """Decodes base64 string to 32-byte key."""
        try:
            raw = base64.b64decode(b64_key.strip())
            if len(raw) != cls.KEY_SIZE_BYTES:
                raise KeyManagementError(
                    f"Invalid key length: Expected {cls.KEY_SIZE_BYTES} bytes, got {len(raw)} bytes."
                )
            return raw
        except Exception as e:
            raise KeyManagementError(f"Failed to decode base64 key: {str(e)}")

    @classmethod
    def save_key_to_file(
        cls,
        key: bytes,
        filepath: str,
        description: str = "Authorized Encryption Key",
        protect_password: Optional[str] = None
    ) -> dict:
        """
        Saves a 256-bit key to a structured JSON file (.key).
        Optionally encrypts the key with a user password using AES-256-GCM.
        Returns metadata about the saved key.
        """
        if len(key) != cls.KEY_SIZE_BYTES:
            raise KeyManagementError(f"Key must be exactly {cls.KEY_SIZE_BYTES} bytes.")

        fingerprint = cls.get_key_fingerprint(key)
        short_id = cls.get_short_key_id(key)
        created_at = datetime.now(timezone.utc).isoformat()

        key_data = {
            "format": cls.KEY_FILE_MAGIC,
            "version": 1,
            "key_id": short_id,
            "fingerprint": fingerprint,
            "description": description,
            "created_at": created_at,
            "is_encrypted": False,
        }

        if protect_password:
            # Encrypt key payload with password
            salt = secrets.token_bytes(cls.SALT_SIZE_BYTES)
            wrap_key = cls.derive_key_from_password(protect_password, salt, cls.DEFAULT_ITERATIONS)
            aesgcm = AESGCM(wrap_key)
            nonce = secrets.token_bytes(12)
            aad = cls.KEY_FILE_MAGIC.encode("utf-8") + short_id.encode("utf-8")
            ciphertext = aesgcm.encrypt(nonce, key, aad)

            key_data.update({
                "is_encrypted": True,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "iterations": cls.DEFAULT_ITERATIONS,
                "encrypted_payload_b64": base64.b64encode(ciphertext).decode("ascii"),
            })
        else:
            # Store plain base64 key with SHA-256 integrity checksum
            key_data.update({
                "key_b64": cls.key_to_base64(key),
                "checksum_sha256": hashlib.sha256(key).hexdigest(),
            })

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(key_data, f, indent=2)

        return key_data

    @classmethod
    def load_key_from_file(
        cls,
        filepath: str,
        password: Optional[str] = None
    ) -> Tuple[bytes, dict]:
        """
        Loads and validates a key from a file.
        Supports:
        1. Structured JSON key files (.key, .json, .sfedkey)
        2. Password-protected structured key files
        3. Raw 32-byte binary or base64 text files
        Returns:
            (key_bytes, metadata_dict)
        """
        if not os.path.isfile(filepath):
            raise KeyManagementError(f"Key file not found: {filepath}")

        # Try reading as JSON first
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read().strip()
                data = json.loads(content)

            if isinstance(data, dict) and data.get("format") == cls.KEY_FILE_MAGIC:
                # Structured SFED key file
                if data.get("is_encrypted"):
                    if not password:
                        raise KeyManagementError(
                            "This key file is password-protected. Please provide the key unlock password."
                        )
                    salt = base64.b64decode(data["salt_b64"])
                    nonce = base64.b64decode(data["nonce_b64"])
                    iterations = data.get("iterations", cls.DEFAULT_ITERATIONS)
                    ciphertext = base64.b64decode(data["encrypted_payload_b64"])

                    wrap_key = cls.derive_key_from_password(password, salt, iterations)
                    aesgcm = AESGCM(wrap_key)
                    short_id = data.get("key_id", "")
                    aad = cls.KEY_FILE_MAGIC.encode("utf-8") + short_id.encode("utf-8")

                    try:
                        key = aesgcm.decrypt(nonce, ciphertext, aad)
                    except InvalidTag:
                        raise KeyManagementError("Incorrect key unlock password or corrupted key file.")

                    if len(key) != cls.KEY_SIZE_BYTES:
                        raise KeyManagementError("Decrypted key has invalid length.")

                    return key, data
                else:
                    # Unencrypted JSON key file
                    key_b64 = data.get("key_b64")
                    if not key_b64:
                        raise KeyManagementError("Key file is missing 'key_b64' field.")
                    key = cls.base64_to_key(key_b64)
                    expected_checksum = data.get("checksum_sha256")
                    if expected_checksum and hashlib.sha256(key).hexdigest() != expected_checksum:
                        raise KeyManagementError("Key checksum mismatch! Key file may be corrupted.")
                    return key, data
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass  # Fall through to raw/base64 check

        # Try reading as base64 string or raw 32-byte binary
        try:
            with open(filepath, "rb") as f:
                raw_bytes = f.read()

            # If exactly 32 bytes, it is raw binary
            if len(raw_bytes) == cls.KEY_SIZE_BYTES:
                meta = {
                    "format": "RAW_BINARY",
                    "key_id": cls.get_short_key_id(raw_bytes),
                    "fingerprint": cls.get_key_fingerprint(raw_bytes),
                }
                return raw_bytes, meta

            # Try parsing as plain base64 text
            text_candidate = raw_bytes.decode("utf-8").strip()
            key = cls.base64_to_key(text_candidate)
            meta = {
                "format": "BASE64_PLAIN",
                "key_id": cls.get_short_key_id(key),
                "fingerprint": cls.get_key_fingerprint(key),
            }
            return key, meta
        except Exception as e:
            raise KeyManagementError(f"Could not load valid 256-bit key from file: {str(e)}")
