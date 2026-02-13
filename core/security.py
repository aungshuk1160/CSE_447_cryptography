from __future__ import annotations

"""Security helpers for the lab requirements.

What we do:
 - Passwords: Django's built-in salted hashing (PBKDF2).
 - PII & post data: encrypted at rest using ONLY asymmetric crypto.
   We implement from scratch:
     1) RSA (chunked textbook RSA) and
     2) ECC EC-ElGamal (secp256k1).
 - Optional multi-level encryption: RSA -> ECC (enabled).
 - Integrity: HMAC-SHA256 (implemented here, using hashlib only).
 - Key management: per-user RSA/ECC keys; private keys are stored encrypted
   with a server "master" RSA key.
"""

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from django.conf import settings

from .crypto.ecc import Point, elgamal_decrypt, elgamal_encrypt
from .crypto.rsa import RSAKeyPair, generate_rsa_keypair, rsa_decrypt_ints, rsa_encrypt_bytes


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# -------------------------
# HMAC (scratch-ish)
# -------------------------


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """HMAC-SHA256 using hashlib as the compression function."""
    block = 64
    if len(key) > block:
        key = hashlib.sha256(key).digest()
    key = key.ljust(block, b"\x00")
    o_key_pad = bytes((b ^ 0x5C) for b in key)
    i_key_pad = bytes((b ^ 0x36) for b in key)
    return hashlib.sha256(o_key_pad + hashlib.sha256(i_key_pad + msg).digest()).digest()


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode("ascii"))


# -------------------------
# Master key management
# -------------------------


MASTER_KEY_DIR = Path(settings.BASE_DIR) / "keys"
MASTER_KEY_FILE = MASTER_KEY_DIR / "master_rsa.json"


@dataclass(frozen=True)
class MasterKeys:
    rsa: RSAKeyPair


def _load_or_create_master_keys() -> MasterKeys:
    MASTER_KEY_DIR.mkdir(exist_ok=True)
    if MASTER_KEY_FILE.exists():
        data = json.loads(MASTER_KEY_FILE.read_text("utf-8"))
        rsa = RSAKeyPair(n=int(data["n"]), e=int(data["e"]), d=int(data["d"]))
        return MasterKeys(rsa=rsa)

    # Create once
    rsa = generate_rsa_keypair(bits=2048)
    MASTER_KEY_FILE.write_text(json.dumps({"n": str(rsa.n), "e": str(rsa.e), "d": str(rsa.d)}), "utf-8")
    try:
        os.chmod(MASTER_KEY_FILE, 0o600)
    except Exception:
        pass
    return MasterKeys(rsa=rsa)


MASTER = _load_or_create_master_keys()


# -------------------------
# User key management
# -------------------------


@dataclass
class UserKeys:
    rsa_n: int
    rsa_e: int
    rsa_d: int
    ecc_priv: int
    ecc_pub: Point


def generate_user_keys() -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (public_dict, private_dict) for a user."""
    from .crypto.ecc import generate_keypair

    rsa = generate_rsa_keypair(bits=2048)
    ecc_priv, ecc_pub = generate_keypair()

    public = {
        "rsa": {"n": str(rsa.n), "e": str(rsa.e)},
        "ecc": {"x": str(ecc_pub.x), "y": str(ecc_pub.y)},
    }
    private = {
        "rsa": {"n": str(rsa.n), "d": str(rsa.d)},
        "ecc": {"d": str(ecc_priv)},
    }
    return public, private


def _rsa_wrap_json(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    ints = rsa_encrypt_bytes(raw, MASTER.rsa.n, MASTER.rsa.e)
    payload = {"rsa_chunks": [str(x) for x in ints], "len": len(raw)}
    return json.dumps(payload)


def _rsa_unwrap_json(payload: str) -> dict[str, Any]:
    data = json.loads(payload)
    chunks = [int(x) for x in data["rsa_chunks"]]
    raw = rsa_decrypt_ints(chunks, MASTER.rsa.n, MASTER.rsa.d)
    raw = raw[: int(data["len"])]
    return json.loads(raw.decode("utf-8"))


def wrap_keys_dict(keys_dict: dict[str, Any]) -> str:
    """Encrypt a JSON-able dict using the server master RSA public key."""
    return _rsa_wrap_json(keys_dict)


def unwrap_keys_dict(wrapped: str) -> dict[str, Any]:
    return _rsa_unwrap_json(wrapped)


# -------------------------
# Field encryption/decryption
# -------------------------


def _ecc_pack(pairs: list[tuple[Point, Point]], expected_len: int, mac: bytes) -> str:
    obj = {
        "len": expected_len,
        "mac": b64e(mac),
        "pairs": [
            {
                "c1x": str(c1.x),
                "c1y": str(c1.y),
                "c2x": str(c2.x),
                "c2y": str(c2.y),
            }
            for (c1, c2) in pairs
        ],
    }
    return json.dumps(obj, separators=(",", ":"))


def _ecc_unpack(payload: str) -> tuple[list[tuple[Point, Point]], int, bytes]:
    obj = json.loads(payload)
    pairs: list[tuple[Point, Point]] = []
    for item in obj["pairs"]:
        c1 = Point(int(item["c1x"]), int(item["c1y"]))
        c2 = Point(int(item["c2x"]), int(item["c2y"]))
        pairs.append((c1, c2))
    return pairs, int(obj["len"]), b64d(obj["mac"])


def encrypt_for_user(plaintext: str, user_public: dict[str, Any]) -> str:
    """Multi-level: RSA encrypt -> ECC encrypt. Returns JSON string."""
    # 1) RSA encrypt plaintext to bytes using user's RSA public
    rsa_n = int(user_public["rsa"]["n"])
    rsa_e = int(user_public["rsa"]["e"])
    pt = plaintext.encode("utf-8")
    rsa_chunks = rsa_encrypt_bytes(pt, rsa_n, rsa_e)
    rsa_obj = {"chunks": [str(x) for x in rsa_chunks], "len": len(pt)}
    rsa_blob = json.dumps(rsa_obj, separators=(",", ":")).encode("utf-8")

    # 2) MAC over RSA blob (integrity)
    mac_key = hashlib.sha256((settings.SECRET_KEY + "|mac").encode("utf-8")).digest()
    mac = hmac_sha256(mac_key, rsa_blob)

    # 3) ECC encrypt RSA blob
    ecc_pub = Point(int(user_public["ecc"]["x"]), int(user_public["ecc"]["y"]))
    pairs = elgamal_encrypt(rsa_blob, ecc_pub)
    return _ecc_pack(pairs, expected_len=len(rsa_blob), mac=mac)


def decrypt_for_user(ciphertext: str, user_private: dict[str, Any], user_public: dict[str, Any]) -> str:
    # 1) ECC decrypt
    ecc_priv = int(user_private["ecc"]["d"])
    pairs, expected_len, mac = _ecc_unpack(ciphertext)
    rsa_blob = elgamal_decrypt(pairs, ecc_priv, expected_len=expected_len)

    # 2) Verify MAC
    mac_key = hashlib.sha256((settings.SECRET_KEY + "|mac").encode("utf-8")).digest()
    if not secrets.compare_digest(hmac_sha256(mac_key, rsa_blob), mac):
        raise ValueError("Integrity check failed (HMAC mismatch)")

    # 3) RSA decrypt
    rsa_obj = json.loads(rsa_blob.decode("utf-8"))
    chunks = [int(x) for x in rsa_obj["chunks"]]
    pt = rsa_decrypt_ints(chunks, int(user_private["rsa"]["n"]), int(user_private["rsa"]["d"]))
    pt = pt[: int(rsa_obj["len"])]
    return pt.decode("utf-8")
