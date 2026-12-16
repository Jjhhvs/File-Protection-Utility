"""
Encryption module for the File Protection Utility.

Implements AES-256-GCM authenticated encryption with password-based key
derivation using PBKDF2HMAC (SHA-256), a unique random 128-bit salt, and a
secure random 96-bit nonce per encryption operation.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Binary file header constants for File Protection Utility v1 (.enc format)
MAGIC_HEADER = b"FPU1"
SALT_SIZE = 16          # 128-bit unique random salt
NONCE_SIZE = 12         # 96-bit random nonce (recommended for AES-GCM)
KEY_SIZE = 32           # 256-bit key for AES-256
PBKDF2_ITERATIONS = 600_000


class EncryptionError(Exception):
    """Raised when file encryption fails due to invalid inputs or I/O issues."""


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit symmetric encryption key from a user password and salt.

    Uses PBKDF2-HMAC-SHA256 with 600,000 iterations so brute-force attacks
    against user passwords are computationally expensive.

    Args:
        password: User-supplied plaintext password (kept in memory only).
        salt: Random bytes unique to the encrypted file.

    Returns:
        A 32-byte (256-bit) derived key suitable for AES-256.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_SIZE:
        raise ValueError(f"Salt must be exactly {SALT_SIZE} bytes.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=bytes(salt),
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def build_encrypted_output_path(
    input_path: str | Path,
    output_path: str | Path | None = None,
) -> Path:
    """
    Determine the destination .enc file path and ensure it never overwrites
    the original source file.
    """
    source = Path(input_path).expanduser().resolve()
    if output_path is None:
        target = Path(f"{source}.enc")
    else:
        target = Path(output_path).expanduser()
        if target.suffix.lower() != ".enc":
            target = Path(f"{target}.enc")
        target = target.resolve()

    if target == source:
        raise EncryptionError(
            "Output path cannot be the same as the original input file."
        )
    return target


def write_bytes_atomically(target_path: Path, data: bytes) -> None:
    """
    Write bytes safely to a temporary file in the target directory and
    atomically replace the destination file to avoid partial/corrupted writes.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as temp_file:
            temp_file.write(data)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, target_path)
    except Exception:
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise


def encrypt_file(
    input_path: str | Path,
    password: str,
    output_path: str | Path | None = None,
    overwrite: bool = False,
) -> Path:
    """
    Encrypt a local file using AES-256-GCM and save it with a .enc extension.

    Output binary layout:
        [4 bytes: MAGIC_HEADER ("FPU1")]
        [16 bytes: random salt]
        [12 bytes: random nonce]
        [N bytes: AES-256-GCM ciphertext + 16-byte authentication tag]

    The 32-byte header (magic + salt + nonce) is passed as Associated Data
    (AAD) to AES-GCM so any tampering with the header also fails verification.

    Args:
        input_path: Path to the plaintext file to encrypt.
        password: Password used to derive the encryption key.
        output_path: Optional destination path (will end in .enc).
        overwrite: Whether to replace an existing .enc file at output_path.

    Returns:
        Path to the newly created encrypted (.enc) file.
    """
    if not password:
        raise EncryptionError("Password cannot be empty.")

    source_path = Path(input_path).expanduser()
    if not source_path.exists():
        raise FileNotFoundError(f"Input file not found: {source_path}")
    if not source_path.is_file():
        raise IsADirectoryError(f"Input path is not a file: {source_path}")

    resolved_source = source_path.resolve()
    target_path = build_encrypted_output_path(resolved_source, output_path)

    if target_path.exists() and not overwrite:
        raise FileExistsError(f"Encrypted file already exists: {target_path}")

    plaintext = resolved_source.read_bytes()

    # Generate a fresh cryptographically secure salt and nonce for every encryption
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(password, salt)
    header = MAGIC_HEADER + salt + nonce

    # AES-256-GCM encrypts plaintext and appends a 16-byte authentication tag
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, header)

    write_bytes_atomically(target_path, header + ciphertext_with_tag)
    return target_path
