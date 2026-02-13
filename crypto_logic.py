import random

# Simplified RSA from scratch
def is_prime(n):
    if n < 2: return False
    for i in range(2, int(n**0.5) + 1):
        if n % i == 0: return False
    return True

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def extended_gcd(a, b):
    if a == 0: return b, 0, 1
    d, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return d, x, y

def mod_inverse(e, phi):
    d, x, y = extended_gcd(e, phi)
    return (x % phi + phi) % phi
# ECC Curve Parameters (Simple Example: y^2 = x^3 + 2x + 2 mod 17)
# For a real project, use larger primes, but the logic remains the same.
CURVE_A = 2
CURVE_B = 2
PRIME_MOD = 17 

def inverse_mod(k, p):
    """Calculates the modular multiplicative inverse using Extended Euclidean Algorithm."""
    if k == 0:
        return None
    if k < 0:
        return p - inverse_mod(-k, p)
    s, old_s = 0, 1
    t, old_t = 1, 0
    r, old_r = p, k
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_s % p

def point_add(P, Q):
    """Adds two points P and Q on the elliptic curve."""
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and y1 != y2:
        return None  # Point at infinity

    if x1 == x2:
        # Point Doubling
        m = (3 * x1 * x1 + CURVE_A) * inverse_mod(2 * y1, PRIME_MOD)
    else:
        # Point Addition
        m = (y2 - y1) * inverse_mod(x2 - x1, PRIME_MOD)
    
    m %= PRIME_MOD
    x3 = (m * m - x1 - x2) % PRIME_MOD
    y3 = (m * (x1 - x3) - y1) % PRIME_MOD
    return (x3, y3)

def custom_ecc_point_mul(scalar, P):
    """The Scalar Multiplication: Result = scalar * P"""
    result = None
    addend = P

    while scalar > 0:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result
def multi_level_encrypt(plaintext, rsa_pub, ecc_generator):
    # 1. RSA Encrypt (Scratch) -> Result is a list of Integers
    rsa_ints = [pow(ord(c), rsa_pub[0], rsa_pub[1]) for c in plaintext]
    
    # 2. ECC Encrypt (Scratch) -> Result is a list of Points (x, y)
    final_ciphertext = []
    for val in rsa_ints:
        # Multi-level: The RSA result becomes the ECC scalar
        point = custom_ecc_point_mul(val, ecc_generator)
        final_ciphertext.append(point)
    
    return final_ciphertext
class CustomRSA:
    @staticmethod
    def generate_keys():
        # In a real lab, use much larger primes
        p, q = 61, 53 
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537
        d = mod_inverse(e, phi)
        return (e, n), (d, n)

    @staticmethod
    def encrypt(text, public_key):
        e, n = public_key
        # Convert string to numbers and encrypt
        return [pow(ord(char), e, n) for char in text]

    @staticmethod
    def decrypt(ciphertext, private_key):
        d, n = private_key
        # Decrypt numbers back to string
        return "".join([chr(pow(char, d, n)) for char in ciphertext])
    
    