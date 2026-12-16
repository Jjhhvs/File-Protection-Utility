"""
Decryption module for the File Protection Utility.

Verifies the .enc file format, derives the AES-256 key from the user password
and stored salt using PBKDF2HMAC (SHA-256), and verifies integrity and
authenticity using AES-256-GCM before restoring the original file.
"""

from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption import (
    MAGIC_HEADER,
    NONCE_SIZE,
    SALT_SIZE,
    derive_key,
    write_bytes_atomically,
)

GCM_TAG_SIZE = 16
HEADER_SIZE = len(MAGIC_HEADER) + SALT_SIZE + NONCE_SIZE
MIN_ENCRYPTED_SIZE = HEADER_SIZE + GCM_TAG_SIZE


class DecryptionError(Exception):
    """Raised when decryption or AES-GCM authentication fails."""


def build_decrypted_output_path(
    encrypted_path: str | Path,
    output_path: str | Path | None = None,
) -> Path:
    """
    Determine the restored plaintext file path from an encrypted file path.
    Strips the trailing .enc extension when present.
    """
    source = Path(encrypted_path).expanduser().resolve()
    if output_path is not None:
        target = Path(output_path).expanduser().resolve()
    elif source.suffix.lower() == ".enc":
        target = source.with_suffix("")
    else:
        target = Path(f"{source}.dec")

    if target == source:
        raise DecryptionError(
            "Output path cannot be the same as the encrypted input file."
        )
    return target


def get_non_conflicting_path(path: Path) -> Path:
    """
    Generate a safe non-overwriting filename (e.g., report_decrypted.txt)
    when the default restored file path already exists on disk.
    """
    if not path.exists():
        return path

    candidate = path.with_name(f"{path.stem}_decrypted{path.suffix}")
    counter = 2
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}_decrypted_{counter}{path.suffix}")
        counter += 1
    return candidate


def decrypt_file(
    encrypted_path: str | Path,
    password: str,
    output_path: str | Path | None = None,
    overwrite: bool = False,
) -> Path:
    """
    Decrypt a .enc file created by File Protection Utility and verify its
    integrity with AES-256-GCM authentication.

    If the password is wrong or any byte of the header, salt, nonce,
    ciphertext, or authentication tag was modified, AES-GCM rejects the file
    and no output file is written.

    Args:
        encrypted_path: Path to the .enc encrypted file.
        password: Password originally used to encrypt the file.
        output_path: Optional destination path for the restored file.
        overwrite: Whether to replace an existing file at output_path.

    Returns:
        Path to the restored plaintext file.
    """
    if not password:
        raise DecryptionError("Password cannot be empty.")

    source_path = Path(encrypted_path).expanduser()
    if not source_path.exists():
        raise FileNotFoundError(f"Encrypted file not found: {source_path}")
    if not source_path.is_file():
        raise IsADirectoryError(f"Encrypted path is not a file: {source_path}")

    resolved_source = source_path.resolve()
    target_path = build_decrypted_output_path(resolved_source, output_path)

    raw_data = resolved_source.read_bytes()
    if len(raw_data) < MIN_ENCRYPTED_SIZE:
        raise DecryptionError(
            "Invalid encrypted file: file is too small or corrupted."
        )

    header = raw_data[:HEADER_SIZE]
    magic = header[: len(MAGIC_HEADER)]
    if magic != MAGIC_HEADER:
        raise DecryptionError(
            "Invalid encrypted file format: unrecognized file header."
        )

    salt_start = len(MAGIC_HEADER)
    nonce_start = salt_start + SALT_SIZE
    salt = header[salt_start:nonce_start]
    nonce = header[nonce_start:HEADER_SIZE]
    ciphertext_with_tag = raw_data[HEADER_SIZE:]

    # Re-derive the 256-bit key using the exact salt stored in the file header
    key = derive_key(password, salt)

    # AES-GCM verifies both ciphertext integrity and header AAD authenticity
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, header)
    except InvalidTag as exc:
        raise DecryptionError(
            "Authentication failed: incorrect password or the encrypted file "
            "has been modified/corrupted."
        ) from exc

    if target_path.exists() and not overwrite:
        raise FileExistsError(f"Output file already exists: {target_path}")

    write_bytes_atomically(target_path, plaintext)
    return target_path
