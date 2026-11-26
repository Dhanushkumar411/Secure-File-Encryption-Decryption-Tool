# 🛡️ Secure File Encryption & Decryption Tool

A cryptographic file security tool built in **Python**, **Cryptography**, and **Tkinter**, implementing **Authenticated Encryption with Associated Data (AEAD)** via **AES-256-GCM**, secure key derivation, authorized key management, and tamper detection.

---

## 📑 Table of Contents
1. [Core Features](#-core-features)
2. [Cryptographic Architecture](#-cryptographic-architecture)
3. [Key Management & Authentication](#-key-management--authentication)
4. [File Format Specification](#-file-format-specification)
5. [Installation & Requirements](#-installation--requirements)
6. [How to Run the Application](#-how-to-run-the-application)
7. [Running the Automated Test Suite](#-running-the-automated-test-suite)
8. [GUI Walkthrough](#-gui-walkthrough)
9. [Project Structure](#-project-structure)

---

## ✨ Core Features

- **Authenticated Encryption (AES-256-GCM)**:
  - Guarantees both **Confidentiality** (data privacy) and **Integrity/Authenticity** (tamper proofing).
  - Employs 128-bit authentication tags per chunk. Any unauthorized modification, bit-flip, or byte truncation is immediately caught and rejected.
- **Authorized Key Modes**:
  1. **Password-Based Derivation**:
     - Key derived using **PBKDF2-HMAC-SHA256** with **600,000 iterations** (OWASP recommendation) and a cryptographically secure 16-byte random salt (`os.urandom(16)`).
  2. **Dedicated 256-Bit Key Files (`.key`)**:
     - Generates 32 cryptographically secure random bytes via `secrets.token_bytes(32)`.
     - Supports saving as structured JSON key files with SHA-256 checksums or raw keys.
     - Optional password encryption (wrapping) for exported key files using AES-256-GCM.
- **Chunked Streaming Engine**:
  - Encrypts and decrypts files in 64 KB streaming chunks.
  - Can safely handle multi-gigabyte files without memory exhaustion.
  - Cryptographically binds header metadata, chunk indices, and final chunk flags as Additional Authenticated Data (AAD) to prevent chunk reordering, dropping, or truncation attacks.
- **Multi-Pass File Shredding**:
  - Optional secure deletion of the original file after encryption (3 overwrite passes: random bytes, zero bytes, random bytes, with filesystem flush).
- **Modern Tkinter GUI**:
  - Tabbed interface (`Encrypt`, `Decrypt`, `Key Management`, `Security Log`).
  - Real-time password strength meter and cryptographically secure random password generator.
  - Background worker threading (`threading.Thread`) ensuring UI remains completely responsive.
  - Visual progress bars, cancellation support, and a detailed Security Audit Log.

---

## 🔒 Cryptographic Architecture

### Why Authenticated Encryption (AEAD)?
Traditional encryption modes (such as AES-CBC without HMAC or AES-CTR) only provide confidentiality. An attacker who modifies bits in transit can alter plaintext messages or manipulate application logic without detection (padding oracle attacks, bit-flipping attacks).

**AES-256-GCM** is an AEAD (Authenticated Encryption with Associated Data) cipher combining:
- **AES Counter Mode (CTR)**: High-speed symmetric encryption.
- **GMAC / GHASH**: Galois Field polynomial evaluation producing a 128-bit authentication tag.

```
+-------------------------------------------------------------------+
| Plaintext Chunk  +  Nonce (96-bit)  +  AAD (Header + Chunk Index) |
+---------------------------------+---------------------------------+
                                  |
                           [ AES-256-GCM ]
                                  |
                                  v
+---------------------------------+---------------------------------+
| Ciphertext Chunk                +  Auth Tag (128-bit / 16 bytes)  |
+-------------------------------------------------------------------+
```

### Additional Authenticated Data (AAD) Binding
In this tool, the header metadata and chunk sequence are bound into the AAD of every chunk:
$$\text{AAD} = \text{Header Bytes} \parallel \text{Chunk Index (uint64)} \parallel \text{IsLastChunkFlag (uint8)}$$

This cryptographic binding ensures:
1. **Header Integrity**: If an attacker modifies the original filename, mode, salt, or iteration count, chunk decryption immediately fails.
2. **Chunk Sequence Protection**: Chunks cannot be swapped, reordered, duplicated, or removed.
3. **Truncation Protection**: An attacker cannot truncate the end of a file because the final chunk flag (`is_last`) is verified inside the tag.

---

## 🔑 Key Management & Authentication

| Feature | Password Mode | Key File Mode |
| :--- | :--- | :--- |
| **Algorithm** | PBKDF2-HMAC-SHA256 | `secrets.token_bytes(32)` |
| **Key Length** | 256 bits (32 bytes) | 256 bits (32 bytes) |
| **Salt** | 16-byte cryptographically secure random salt | N/A (16 zero bytes reserved) |
| **Iterations** | 600,000 rounds (OWASP 2024 standard) | N/A |
| **Tamper Detection** | `InvalidTag` $\rightarrow$ `AuthenticationError` | `InvalidTag` $\rightarrow$ `AuthenticationError` |
| **Storage** | Stored inside encrypted file header | Exportable `.key` / `.sfedkey` file |

### Key Identification & Fingerprints
Every key has a unique **SHA-256 Fingerprint**:
```
3A:8F:B1:02:C9:44:E1:92:D4:55:01:89:12:F6:AA:3B:...
```
and a 12-character short Key ID (e.g. `B4F1A093CE12`) displayed in the UI to easily identify authorized keys.

---

## 📦 File Format Specification (`.sfed`)

An encrypted file (`.sfed`) consists of a binary **Header** followed by sequential **Authenticated Chunks**:

```
+--------------------------------------------------------------------+
|                         SFED File Header                           |
+--------------------------------------------------------------------+
| Magic: 'SFED' (4B)                                                 |
| Version: 0x01 (1B)                                                 |
| Key Mode: 0x01 (Password) or 0x02 (Keyfile) (1B)                   |
| Salt: 16 bytes random salt                                         |
| PBKDF2 Iterations: 600,000 (4B, uint32)                            |
| Chunk Size: 65,536 bytes (4B, uint32)                              |
| Total Plaintext Size (8B, uint64)                                  |
| Filename Length (2B, uint16) + Original Filename (UTF-8)           |
+--------------------------------------------------------------------+
|                     Authenticated Chunk 0                          |
+--------------------------------------------------------------------+
| Chunk Index (4B) | IsLast (1B) | Nonce (12B) | Ciphertext Len (4B) |
| Ciphertext Payload + 16-byte AES-GCM Authentication Tag            |
+--------------------------------------------------------------------+
|                     Authenticated Chunk 1... N                     |
+--------------------------------------------------------------------+
```

---

## 💻 Installation & Requirements

- **Python**: 3.10+ (Tested on Python 3.12)
- **Dependencies**: `cryptography>=42.0.0`
- **GUI Toolkit**: `tkinter` (bundled with standard Python installations)

Install requirements:
```bash
pip install -r requirements.txt
```

---

## 🚀 How to Run the Application

Launch the GUI application by running:
```bash
python main.py
```

---

## 🧪 Running the Automated Test Suite

A comprehensive test suite is included in `test_crypto.py`. It rigorously tests:
- Cryptographic key generation, fingerprints, and base64 roundtrips.
- Plain and password-protected `.key` files.
- Small files, large multi-chunk files (160 KB+), and empty files (0 bytes).
- Rejection of unauthorized keys and incorrect passwords.
- Real-time tamper detection (bit-flipping, header tampering, chunk truncation, trailing data injection).
- Secure multi-pass file shredding.

Run the tests with:
```bash
python -m unittest test_crypto.py -v
```

---

## 🖥️ GUI Walkthrough

1. **Encrypt File**:
   - Select any file to encrypt.
   - Choose between **Password** (with live strength meter and password generator) or **Key File** (`.key`).
   - Specify output path (auto-fills `.sfed`).
   - Optional: enable secure multi-pass file shredding.
   - Click **Encrypt File with Authenticated AES-256-GCM**.
2. **Decrypt File**:
   - Select any `.sfed` file.
   - The UI automatically inspects the header, detects the original filename, plaintext size, and encryption mode.
   - Enter the password or select the authorized key file.
   - Click **Decrypt & Verify Authenticated Integrity**.
3. **Key Management**:
   - Generate fresh 256-bit cryptographic keys.
   - Inspect key fingerprints, copy base64 strings.
   - Save keys to `.key` files with optional AES-GCM password wrapping.
   - Inspect and validate existing key files.
4. **Security Log**:
   - Real-time audit log of all cryptographic actions, timestamps, and security events.
   - Export log to text file for auditing.

---

## 📂 Project Structure

```
y:\en decription\
├── crypto_engine.py    # Authenticated encryption (AES-256-GCM) & streaming engine
├── key_manager.py      # 256-bit key generation, PBKDF2 derivation & key file storage
├── utils.py            # Password strength meter, generator & multi-pass file shredder
├── gui.py              # Tkinter / ttk graphical interface with background threading
├── main.py             # Application launcher
├── test_crypto.py      # Automated unit test suite (18 unit tests)
├── requirements.txt    # Project dependencies
└── README.md           # Documentation
```
