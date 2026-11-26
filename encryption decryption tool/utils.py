"""
Utility functions for Secure File Encryption & Decryption Tool
Includes password strength evaluation, secure password generation,
byte formatting, and secure file shredding.
"""

import os
import secrets
import string
from typing import Tuple


def evaluate_password_strength(password: str) -> Tuple[int, str, str]:
    """
    Evaluates password strength.
    Returns:
        (score [0-4], label, hex_color)
    """
    if not password:
        return 0, "Empty", "#95a5a6"

    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)

    classes_count = sum([has_upper, has_lower, has_digit, has_special])

    # Scoring algorithm
    score = 0
    if length >= 8:
        score += 1
    if length >= 12 and classes_count >= 2:
        score += 1
    if length >= 14 and classes_count >= 3:
        score += 1
    if length >= 16 and classes_count == 4:
        score += 1

    labels = {
        0: ("Very Weak", "#e74c3c"),     # Red
        1: ("Weak", "#e67e22"),          # Orange
        2: ("Fair", "#f1c40f"),          # Yellow
        3: ("Strong", "#2ecc71"),        # Light Green
        4: ("Very Strong", "#27ae60"),    # Dark Green
    }

    label, color = labels.get(score, ("Weak", "#e67e22"))
    return score, label, color


def generate_secure_password(length: int = 20, include_symbols: bool = True) -> str:
    """
    Generates a cryptographically secure random password.
    Ensures at least 1 uppercase, 1 lowercase, 1 digit, and 1 symbol (if requested).
    """
    if length < 8:
        length = 8

    charset = string.ascii_letters + string.digits
    symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    if include_symbols:
        charset += symbols

    # Guarantee one of each character category
    guaranteed = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    if include_symbols:
        guaranteed.append(secrets.choice(symbols))

    # Fill remaining characters
    remaining_len = length - len(guaranteed)
    remaining = [secrets.choice(charset) for _ in range(remaining_len)]
    all_chars = guaranteed + remaining

    # Cryptographically secure shuffle
    shuffled = []
    while all_chars:
        idx = secrets.randbelow(len(all_chars))
        shuffled.append(all_chars.pop(idx))

    return "".join(shuffled)


def format_bytes(size: int) -> str:
    """Formats raw byte count into human readable unit string."""
    if size < 0:
        return "0 B"
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024.0:
            return f"{size:.2f} {unit}" if unit != "B" else f"{size} B"
        size /= 1024.0
    return f"{size:.2f} PB"


def secure_shred_file(filepath: str, passes: int = 3) -> bool:
    """
    Securely shreds a file by overwriting it multiple times before deletion.
    Pass 1: Random bytes
    Pass 2: Zero bytes
    Pass 3: Random bytes
    """
    if not os.path.isfile(filepath):
        return False

    try:
        file_size = os.path.getsize(filepath)
        chunk_size = 64 * 1024  # 64 KB

        with open(filepath, "r+b") as f:
            for p in range(passes):
                f.seek(0)
                bytes_left = file_size
                is_zero_pass = (p == 1)

                while bytes_left > 0:
                    current_chunk = min(bytes_left, chunk_size)
                    if is_zero_pass:
                        f.write(b"\x00" * current_chunk)
                    else:
                        f.write(os.urandom(current_chunk))
                    bytes_left -= current_chunk

                f.flush()
                os.fsync(f.fileno())

        # Finally remove the file
        os.remove(filepath)
        return True
    except Exception:
        # Fallback to standard delete if overwrite failed
        try:
            os.remove(filepath)
            return True
        except Exception:
            return False
