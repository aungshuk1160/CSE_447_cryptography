from __future__ import annotations

from django.conf import settings
from django.db import models

from .security import decrypt_for_user, encrypt_for_user, sha256_hex


class UserKeys(models.Model):
    """Per-user key material.

    - public_keys: stored encrypted (still not plaintext in DB)
    - wrapped_private_keys: encrypted with server master RSA key
    """

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    wrapped_public_keys = models.TextField()
    wrapped_private_keys = models.TextField()
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

class UserProfile(models.Model):
    """User PII encrypted at rest.

    - Encrypted fields are what we store in the DB.
    - *_hash fields are deterministic SHA-256 hashes used for lookup.

    This design keeps the database values confidential while still allowing
    a fast login lookup (without decrypting every row).
    """

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

    # Encrypted payloads (RSA->ECC)
    encrypted_username = models.TextField()
    encrypted_email = models.TextField()
    encrypted_contact = models.TextField(blank=True, default="")

    # Deterministic lookup helpers
    username_hash = models.CharField(max_length=64, unique=True)
    email_hash = models.CharField(max_length=64, unique=True)

    created_at = models.DateTimeField(auto_now_add=True)

    def set_pii(self, *, username: str, email: str, contact: str | None = None, public_keys: dict) -> None:
        self.encrypted_username = encrypt_for_user(username, public_keys)
        self.encrypted_email = encrypt_for_user(email, public_keys)
        self.encrypted_contact = encrypt_for_user(contact or "", public_keys)
        self.username_hash = sha256_hex(username.strip().lower())
        self.email_hash = sha256_hex(email.strip().lower())

    def get_plain(self, *, private_keys: dict, public_keys: dict) -> dict[str, str]:
        return {
            "username": decrypt_for_user(self.encrypted_username, private_keys, public_keys),
            "email": decrypt_for_user(self.encrypted_email, private_keys, public_keys),
            "contact": decrypt_for_user(self.encrypted_contact, private_keys, public_keys) if self.encrypted_contact else "",
        }

    def __str__(self) -> str:
        return f"Profile({self.user_id})"


class Post(models.Model):
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    encrypted_title = models.TextField()
    encrypted_body = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def set_content(self, *, title: str, body: str, public_keys: dict) -> None:
        self.encrypted_title = encrypt_for_user(title, public_keys)
        self.encrypted_body = encrypt_for_user(body, public_keys)

    def get_content(self, *, private_keys: dict, public_keys: dict) -> dict[str, str]:
        return {
            "title": decrypt_for_user(self.encrypted_title, private_keys, public_keys),
            "body": decrypt_for_user(self.encrypted_body, private_keys, public_keys),
        }

