"""Scratch elliptic curve arithmetic + EC-ElGamal encryption (educational).

We use the secp256k1 curve parameters (same as Bitcoin), but the implementation
here is from scratch using Python big integers.

Encryption scheme: EC-ElGamal
 - Public key: Q = d*G
 - Encrypt point M: (C1, C2) = (k*G, M + k*Q)
 - Decrypt: M = C2 - d*C1

Message encoding:
 - Split bytes into 31-byte chunks.
 - For each chunk, build x = (m << 8) + ctr, try ctr=0..255 until x is a valid
   curve x-coordinate. That yields a point M=(x,y).
 - On decode, recover m = x >> 8.

IMPORTANT:
 - This is for coursework. EC-ElGamal with this encoding is not hardened and
   should not be used for production.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass


# secp256k1 parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
GY = 32670510020758816978083085130507043184471273380659243275938904335757337482424


def modinv(a: int, m: int) -> int:
    if a == 0:
        raise ZeroDivisionError
    # Fermat (m is prime for field operations)
    return pow(a, m - 2, m)


def legendre_symbol(a: int, p: int) -> int:
    return pow(a, (p - 1) // 2, p)


def modsqrt(a: int, p: int) -> int | None:
    """Tonelli-Shanks for prime p. Return sqrt(a) mod p if exists."""
    if a == 0:
        return 0
    if legendre_symbol(a, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)

    # Factor p-1 = q*2^s with q odd
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1

    # Find z quadratic non-residue
    z = 2
    while legendre_symbol(z, p) != p - 1:
        z += 1

    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)

    while t != 1:
        i = 1
        t2i = pow(t, 2, p)
        while t2i != 1:
            t2i = pow(t2i, 2, p)
            i += 1
            if i == m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = pow(b, 2, p)
        t = (t * c) % p
        r = (r * b) % p
    return r


@dataclass(frozen=True)
class Point:
    x: int
    y: int


INF = None  # type: ignore


def is_on_curve(Pt: Point | None) -> bool:
    if Pt is None:
        return True
    return (Pt.y * Pt.y - (Pt.x * Pt.x * Pt.x + A * Pt.x + B)) % P == 0


def point_neg(Pt: Point | None) -> Point | None:
    if Pt is None:
        return None
    return Point(Pt.x, (-Pt.y) % P)


def point_add(P1: Point | None, P2: Point | None) -> Point | None:
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    if P1.x == P2.x and (P1.y != P2.y or P1.y == 0):
        return None

    if P1.x == P2.x:
        m = (3 * P1.x * P1.x + A) * modinv(2 * P1.y, P) % P
    else:
        m = (P2.y - P1.y) * modinv(P2.x - P1.x, P) % P

    x3 = (m * m - P1.x - P2.x) % P
    y3 = (m * (P1.x - x3) - P1.y) % P
    return Point(x3, y3)


def scalar_mult(k: int, Pt: Point | None) -> Point | None:
    if k % N == 0 or Pt is None:
        return None
    if k < 0:
        return scalar_mult(-k, point_neg(Pt))
    result = None
    addend = Pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


G = Point(GX, GY)


def generate_keypair() -> tuple[int, Point]:
    d = secrets.randbelow(N - 1) + 1
    Q = scalar_mult(d, G)
    assert Q is not None
    return d, Q


def encode_to_point(chunk: bytes) -> Point:
    if len(chunk) > 31:
        raise ValueError("Chunk too large")
    m = int.from_bytes(chunk, "big")
    for ctr in range(256):
        x = ((m << 8) + ctr) % P
        rhs = (pow(x, 3, P) + A * x + B) % P
        y = modsqrt(rhs, P)
        if y is None:
            continue
        Pt = Point(x, y)
        if is_on_curve(Pt):
            return Pt
    raise ValueError("Failed to encode chunk to curve point")


def decode_from_point(Pt: Point) -> bytes:
    m = Pt.x >> 8
    # We don't know original chunk length; caller will trim based on total length.
    return m.to_bytes(31, "big").lstrip(b"\x00")


def elgamal_encrypt(plaintext: bytes, pub: Point) -> list[tuple[Point, Point]]:
    out: list[tuple[Point, Point]] = []
    for i in range(0, len(plaintext), 31):
        chunk = plaintext[i : i + 31]
        M = encode_to_point(chunk)
        k = secrets.randbelow(N - 1) + 1
        C1 = scalar_mult(k, G)
        kQ = scalar_mult(k, pub)
        assert C1 is not None and kQ is not None
        C2 = point_add(M, kQ)
        assert C2 is not None
        out.append((C1, C2))
    return out


def elgamal_decrypt(pairs: list[tuple[Point, Point]], priv: int, expected_len: int) -> bytes:
    out = bytearray()
    for C1, C2 in pairs:
        dC1 = scalar_mult(priv, C1)
        assert dC1 is not None
        M = point_add(C2, point_neg(dC1))
        assert M is not None
        out.extend(decode_from_point(M))
    return bytes(out)[:expected_len]
