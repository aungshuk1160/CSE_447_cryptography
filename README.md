# CryptoBlog (Django) — RSA + ECC (scratch) Encrypted Login/Registration

This project fixes the **login/registration** workflow so that user PII is:

- **Encrypted in the database (SQLite)**: username, email, contact
- **Decrypted only in the UI** (dashboard), at runtime
- Passwords are **hashed** using Django (never decrypted)

## How crypto works (meets CSE447 requirements)

This project stores *no* user PII or post content in plaintext. We use **asymmetric-only** encryption:

- RSA (scratch, chunked textbook RSA) 
- ECC (scratch, secp256k1 arithmetic + EC-ElGamal)

Multi-level encryption used for data-at-rest:

1. RSA encrypts the plaintext
2. ECC encrypts the RSA ciphertext

Integrity is verified with HMAC-SHA256.
- For login lookup, we store deterministic SHA-256 hashes (`username_hash`, `email_hash`) while keeping the real values encrypted.

## Run locally (VS Code)

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python manage.py migrate
python manage.py runserver
```

Open:

- Home: `http://127.0.0.1:8000/`
- Register: `http://127.0.0.1:8000/register/`
- Login: `http://127.0.0.1:8000/login/`

## Two-step authentication (2FA)

Login is a 2-step flow:

1) username + password
2) OTP verification

By default OTPs are printed to the console (Django console email backend) for easy testing.

## Verify encryption in DB

After you register a user, open `db.sqlite3` in SQLite Browser and check the `core_userprofile` table.
The columns `encrypted_*` will contain JSON ciphertext blobs (RSA-&gt;ECC) + MAC, not plaintext.
