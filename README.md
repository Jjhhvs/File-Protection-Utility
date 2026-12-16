# File Protection Utility

A beginner-friendly Python command-line application for encrypting and decrypting files using **AES-256-GCM** symmetric authenticated encryption and **PBKDF2-HMAC-SHA256** password-based key derivation.

---

## Features

1. **AES-256-GCM Authenticated Encryption (`cryptography`)**
   - Uses a 256-bit (32-byte) key derived from your password.
   - Provides both **confidentiality** (encryption) and **integrity/authenticity** (16-byte GCM authentication tag).
2. **Secure Key Derivation (`PBKDF2HMAC` + SHA-256)**
   - Derives the AES-256 key from your password using `PBKDF2HMAC` with `SHA-256` and `600,000` iterations.
3. **Unique Random Salt & Nonce Per Encryption**
   - Generates a fresh cryptographically secure **16-byte random salt** (`os.urandom(16)`) for every encryption.
   - Generates a fresh cryptographically secure **12-byte random nonce** (`os.urandom(12)`) for every encryption.
4. **Tamper & Wrong-Password Detection**
   - Authenticates the file header (`MAGIC_HEADER + salt + nonce`) as Associated Data (AAD) alongside the ciphertext using AES-GCM.
   - Displays a clear error message and refuses to write output if the password is incorrect or if the `.enc` file has been modified or corrupted.
5. **Safe Atomic File Writes & Interactive CLI**
   - `1. Encrypt a file` (saves output with `.enc` extension)
   - `2. Decrypt a file` (restores original file after verifying authentication)
   - `3. Exit`

---

## Project Structure

```text
File-Protection-Utility/
│
├── main.py                        # Interactive CLI menu & workflow handlers
├── encryption.py                  # PBKDF2HMAC key derivation & AES-256-GCM encryption
├── decryption.py                  # Header validation, AES-GCM verification & decryption
├── requirements.txt               # Python dependency (cryptography)
├── README.md                      # Documentation and step-by-step run/test guide
└── tests/
    └── test_file_protection.py    # Automated unit & CLI tests
```

---

## Encrypted File Format (`.enc`)

Each `.enc` file stores the following binary layout:

```text
[4 bytes: Magic "FPU1"] [16 bytes: Salt] [12 bytes: Nonce] [Ciphertext + 16-byte GCM Tag]
```

- `FPU1` + `salt` + `nonce` are also passed as **Associated Data (AAD)** to AES-GCM so any modification to the header, salt, nonce, ciphertext, or tag fails authentication.

---

## How to Run on Windows (Step-by-Step)

1. **Open PowerShell or Command Prompt** and navigate into the `File-Protection-Utility` folder:
   ```powershell
   cd File-Protection-Utility
   ```

2. **(Optional, recommended) Create and activate a virtual environment:**
   ```powershell
   py -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   *(If `python` is already on your PATH, you can use `python` instead of `py`.)*

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Run the application:**
   ```powershell
   py main.py
   ```

---

## How to Test Step-by-Step

### 1. Automated Tests
Run the included test suite to verify encryption, decryption, unique salt/nonce generation, wrong-password rejection, tamper detection, and CLI menu interaction:

```powershell
py -m unittest discover -s tests -v
```

### 2. Manual CLI Testing
1. Create a sample file (for example, `sample.txt`) in `File-Protection-Utility` with any text inside.
2. Run `py main.py`.
3. **Encrypt:** Choose option `1`, enter `sample.txt`, and enter + confirm a strong password.
   - Verify `sample.txt.enc` is created and its contents are unreadable ciphertext.
4. **Test Wrong Password:** Choose option `2`, enter `sample.txt.enc`, and enter a wrong password.
   - Confirm the tool prints an authentication failure error and does not write a decrypted file.
5. **Test Tampering Detection:** Modify 1 byte in `sample.txt.enc` (e.g., via a hex editor or Python), then choose option `2` with the **correct** password.
   - Confirm the tool rejects the modified file with an authentication error.
6. **Decrypt Successfully:** Using an unmodified `sample.txt.enc`, choose option `2` and enter the **correct** password.
   - Confirm the decrypted file matches the original `sample.txt` byte-for-byte.
7. **Exit:** Choose option `3` to exit cleanly.
