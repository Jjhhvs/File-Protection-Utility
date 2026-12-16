"""
File Protection Utility (CLI Entry Point)
-----------------------------------------
A beginner-friendly command-line application for encrypting and decrypting
files using AES-256-GCM authenticated encryption and PBKDF2-HMAC-SHA256
password-based key derivation.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path
from typing import Optional

from decryption import (
    DecryptionError,
    build_decrypted_output_path,
    decrypt_file,
    get_non_conflicting_path,
)
from encryption import (
    EncryptionError,
    MAGIC_HEADER,
    NONCE_SIZE,
    PBKDF2_ITERATIONS,
    SALT_SIZE,
    build_encrypted_output_path,
    derive_key,
    encrypt_file,
)

# Re-export core symbols so callers/tests can import from main, encryption, or decryption
__all__ = [
    "MAGIC_HEADER",
    "SALT_SIZE",
    "NONCE_SIZE",
    "PBKDF2_ITERATIONS",
    "EncryptionError",
    "DecryptionError",
    "derive_key",
    "encrypt_file",
    "decrypt_file",
    "main",
]


def clean_path_input(raw_path: str) -> str:
    """Trim whitespace and surrounding quotes (helpful when dragging files into a terminal)."""
    return raw_path.strip().strip('"').strip("'")


def prompt_password(prompt_text: str) -> str:
    """Prompt for a password securely, hiding typed characters in interactive terminals."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt_text)
    # Fallback for non-interactive or piped stdin (e.g., automated tests)
    print(prompt_text, end="", flush=True)
    return sys.stdin.readline().rstrip("\r\n")


def resolve_output_path(default_output: Path) -> Optional[Path]:
    """
    Ensure we do not silently overwrite an existing file.
    If default_output already exists, ask the user to overwrite, use a safe
    non-conflicting filename, or cancel.
    """
    if not default_output.exists():
        return default_output

    choice = input(
        f"Output file '{default_output}' already exists. Overwrite? (y/n): "
    ).strip().lower()
    if choice in ("y", "yes"):
        return default_output

    suggested = get_non_conflicting_path(default_output)
    alt_input = clean_path_input(
        input(
            f"Enter a new path, press Enter to save as '{suggested.name}', "
            "or type 'cancel': "
        )
    )
    if alt_input.lower() == "cancel":
        print("Operation cancelled.")
        return None
    if not alt_input:
        return suggested
    return Path(alt_input).expanduser()


def handle_encrypt() -> None:
    """Interactive CLI workflow for encrypting a file with AES-256-GCM."""
    raw_input = clean_path_input(input("\nEnter path of the file to encrypt: "))
    if not raw_input:
        print("Error: No file path provided.")
        return

    input_path = Path(raw_input).expanduser()
    if not input_path.is_file():
        print(f"Error: File not found -> '{input_path}'")
        return

    password = prompt_password("Enter encryption password: ")
    if not password:
        print("Error: Password cannot be empty.")
        return

    confirm_password = prompt_password("Confirm encryption password: ")
    if password != confirm_password:
        print("Error: Passwords do not match. Encryption cancelled.")
        return

    try:
        default_output = build_encrypted_output_path(input_path)
    except EncryptionError as exc:
        print(f"Error: {exc}")
        return

    output_path = resolve_output_path(default_output)
    if output_path is None:
        return

    try:
        print("Deriving AES-256 key (PBKDF2-HMAC-SHA256) and encrypting file...")
        saved_path = encrypt_file(
            input_path=input_path,
            password=password,
            output_path=output_path,
            overwrite=True,
        )
        print(f"Success! Encrypted file saved to: {saved_path}")
    except (EncryptionError, OSError, ValueError) as exc:
        print(f"Error during encryption: {exc}")


def handle_decrypt() -> None:
    """Interactive CLI workflow for decrypting and authenticating a .enc file."""
    raw_input = clean_path_input(input("\nEnter path of the .enc file to decrypt: "))
    if not raw_input:
        print("Error: No file path provided.")
        return

    input_path = Path(raw_input).expanduser()
    if not input_path.is_file():
        print(f"Error: File not found -> '{input_path}'")
        return

    password = prompt_password("Enter decryption password: ")
    if not password:
        print("Error: Password cannot be empty.")
        return

    try:
        default_output = build_decrypted_output_path(input_path)
    except DecryptionError as exc:
        print(f"Error: {exc}")
        return

    output_path = resolve_output_path(default_output)
    if output_path is None:
        return

    try:
        print("Deriving key, verifying AES-GCM integrity tag, and decrypting file...")
        saved_path = decrypt_file(
            encrypted_path=input_path,
            password=password,
            output_path=output_path,
            overwrite=True,
        )
        print(f"Success! File decrypted and verified at: {saved_path}")
    except (DecryptionError, OSError, ValueError) as exc:
        print(f"Error: Decryption failed! {exc}")


def main() -> None:
    """Run the File Protection Utility interactive CLI menu."""
    print("=" * 52)
    print("        File Protection Utility (AES-256-GCM)")
    print("=" * 52)

    while True:
        print("\nChoose an option:")
        print("1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Exit")

        choice = input("Enter your choice (1/2/3): ").strip()

        if choice == "1":
            handle_encrypt()
        elif choice == "2":
            handle_decrypt()
        elif choice == "3":
            print("Exiting File Protection Utility. Goodbye!")
            break
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
