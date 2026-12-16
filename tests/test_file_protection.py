"""Unit and CLI tests for the File Protection Utility."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure the File-Protection-Utility directory is importable
PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from decryption import DecryptionError, decrypt_file
from encryption import MAGIC_HEADER, NONCE_SIZE, SALT_SIZE, encrypt_file


class TestFileProtectionUtility(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.sample_path = Path(self.temp_dir.name) / "secret.txt"
        self.sample_bytes = b"Top secret cybersecurity internship payload!\nLine 2: 1234567890"
        self.sample_path.write_bytes(self.sample_bytes)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_encrypt_and_decrypt_round_trip(self) -> None:
        enc_path = encrypt_file(self.sample_path, "StrongPass#2026")
        self.assertEqual(enc_path.suffix, ".enc")
        self.assertTrue(enc_path.is_file())

        enc_data = enc_path.read_bytes()
        self.assertTrue(enc_data.startswith(MAGIC_HEADER))
        self.assertNotIn(self.sample_bytes, enc_data)

        dec_path = Path(self.temp_dir.name) / "secret_restored.txt"
        decrypt_file(enc_path, "StrongPass#2026", output_path=dec_path)

        self.assertEqual(dec_path.read_bytes(), self.sample_bytes)

    def test_unique_salt_and_nonce_per_encryption(self) -> None:
        enc_1 = encrypt_file(
            self.sample_path,
            "SamePassword!",
            output_path=Path(self.temp_dir.name) / "out1.enc",
        )
        enc_2 = encrypt_file(
            self.sample_path,
            "SamePassword!",
            output_path=Path(self.temp_dir.name) / "out2.enc",
        )

        data1 = enc_1.read_bytes()
        data2 = enc_2.read_bytes()

        header_len = len(MAGIC_HEADER)
        salt1 = data1[header_len : header_len + SALT_SIZE]
        salt2 = data2[header_len : header_len + SALT_SIZE]
        nonce1 = data1[header_len + SALT_SIZE : header_len + SALT_SIZE + NONCE_SIZE]
        nonce2 = data2[header_len + SALT_SIZE : header_len + SALT_SIZE + NONCE_SIZE]

        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(data1, data2)

    def test_wrong_password_raises_decryption_error(self) -> None:
        enc_path = encrypt_file(self.sample_path, "CorrectPassword123")
        dec_path = Path(self.temp_dir.name) / "should_not_exist.txt"

        with self.assertRaises(DecryptionError):
            decrypt_file(enc_path, "WrongPassword123", output_path=dec_path)

        self.assertFalse(dec_path.exists())

    def test_modified_ciphertext_raises_decryption_error(self) -> None:
        enc_path = encrypt_file(self.sample_path, "IntegrityPass!")
        tampered = bytearray(enc_path.read_bytes())

        # Flip one bit in the last byte (GCM tag / ciphertext)
        tampered[-1] ^= 0x01
        enc_path.write_bytes(bytes(tampered))

        dec_path = Path(self.temp_dir.name) / "tampered_out.txt"
        with self.assertRaises(DecryptionError):
            decrypt_file(enc_path, "IntegrityPass!", output_path=dec_path)

        self.assertFalse(dec_path.exists())

    def test_modified_header_is_rejected(self) -> None:
        enc_path = encrypt_file(self.sample_path, "HeaderPass!")
        tampered = bytearray(enc_path.read_bytes())

        tampered[0] ^= 0xFF
        enc_path.write_bytes(bytes(tampered))

        dec_path = Path(self.temp_dir.name) / "header_out.txt"
        with self.assertRaises(DecryptionError):
            decrypt_file(enc_path, "HeaderPass!", output_path=dec_path)

    def test_cli_encrypt_decrypt_and_error_handling(self) -> None:
        # 1) Encrypt via CLI menu
        cli_input_encrypt = f"1\n{self.sample_path}\nCliPass#99\nCliPass#99\n3\n"
        proc_enc = subprocess.run(
            [sys.executable, str(PROJECT_DIR / "main.py")],
            input=cli_input_encrypt,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(proc_enc.returncode, 0)
        self.assertIn("Success! Encrypted file saved to:", proc_enc.stdout)

        enc_path = Path(f"{self.sample_path}.enc")
        self.assertTrue(enc_path.is_file())

        # Remove original file so decrypt restores to default path cleanly
        os.remove(self.sample_path)

        # 2) Attempt decrypt with wrong password via CLI menu
        cli_input_bad = f"2\n{enc_path}\nBadPass\n3\n"
        proc_bad = subprocess.run(
            [sys.executable, str(PROJECT_DIR / "main.py")],
            input=cli_input_bad,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(proc_bad.returncode, 0)
        self.assertIn("Error: Decryption failed!", proc_bad.stdout)
        self.assertFalse(self.sample_path.exists())

        # 3) Decrypt with correct password via CLI menu
        cli_input_good = f"2\n{enc_path}\nCliPass#99\n3\n"
        proc_good = subprocess.run(
            [sys.executable, str(PROJECT_DIR / "main.py")],
            input=cli_input_good,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(proc_good.returncode, 0)
        self.assertIn("Success! File decrypted and verified at:", proc_good.stdout)
        self.assertEqual(self.sample_path.read_bytes(), self.sample_bytes)


if __name__ == "__main__":
    unittest.main()
