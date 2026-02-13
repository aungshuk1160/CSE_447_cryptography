"""Scratch RSA implementation (educational).

Implements:
 - Miller-Rabin primality test
 - RSA key generation
 - Textbook RSA encryption with simple chunking

IMPORTANT:
 - This is for coursework.
 - Textbook RSA (no OAEP/PSS) is NOT secure for production.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Iterable


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x1, y1 = _egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a % m, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m


def _decompose(n: int) -> tuple[int, int]:
    """Return (s, d) such that n-1 = 2^s * d with d odd."""
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    return s, d


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    s, d = _decompose(n)
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    if bits < 128:
        raise ValueError("Use at least 128 bits for primes in this lab")
    while True:
        # Ensure odd and top bit set
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


@dataclass(frozen=True)
class RSAKeyPair:
    n: int
    e: int
    d: int

    @property
    def public(self) -> tuple[int, int]:
        return self.n, self.e

    @property
    def private(self) -> tuple[int, int]:
        return self.n, self.d


def generate_rsa_keypair(bits: int = 2048, e: int = 65537) -> RSAKeyPair:
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        d = modinv(e, phi)
        return RSAKeyPair(n=n, e=e, d=d)


def _chunks(data: bytes, size: int) -> Iterable[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


def rsa_encrypt_bytes(data: bytes, n: int, e: int) -> list[int]:
    """Encrypt bytes with RSA public key and return list of integers.

    We chunk plaintext so each chunk interpreted as big-endian integer is < n.
    """
    k = (n.bit_length() + 7) // 8
    # Keep 1 byte margin so m < n even with leading zeros.
    max_chunk = k - 2
    out: list[int] = []
    for chunk in _chunks(data, max_chunk):
        m = int.from_bytes(chunk, "big")
        c = pow(m, e, n)
        out.append(c)
    return out


def rsa_decrypt_ints(chunks: list[int], n: int, d: int) -> bytes:
    k = (n.bit_length() + 7) // 8
    max_chunk = k - 2
    out = bytearray()
    for c in chunks:
        m = pow(c, d, n)
        b = m.to_bytes(max_chunk, "big")
        out.extend(b.lstrip(b"\x00"))
    return bytes(out)
