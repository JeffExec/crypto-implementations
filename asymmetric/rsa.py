"""
RSA (Rivest-Shamir-Adleman) Implementation
==========================================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

RSA is based on the difficulty of factoring large composite numbers.

Key concepts:
- Public key: (n, e) where n = p*q and e is the public exponent
- Private key: d where e*d ≡ 1 (mod φ(n))
- Encryption: c = m^e mod n
- Decryption: m = c^d mod n

Security relies on:
- Large prime numbers (at least 2048 bits in practice)
- Proper padding (PKCS#1 v1.5 or OAEP)
- Secure random number generation

This implementation uses small primes for demonstration.
Real RSA needs 1024+ bit primes.
"""

import random
import hashlib
from typing import Tuple


def gcd(a: int, b: int) -> int:
    """Euclidean algorithm for GCD."""
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Extended Euclidean algorithm.
    Returns (gcd, x, y) where ax + by = gcd(a, b)
    """
    if a == 0:
        return b, 0, 1
    
    gcd_val, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    
    return gcd_val, x, y


def mod_inverse(a: int, m: int) -> int:
    """
    Modular multiplicative inverse using extended Euclidean algorithm.
    Returns x such that (a * x) % m == 1
    """
    gcd_val, x, _ = extended_gcd(a % m, m)
    
    if gcd_val != 1:
        raise ValueError(f"Modular inverse doesn't exist for {a} mod {m}")
    
    return (x % m + m) % m


def is_prime_miller_rabin(n: int, k: int = 40) -> bool:
    """
    Miller-Rabin primality test.
    
    This is a probabilistic test. With k=40 rounds,
    the probability of a false positive is < 2^(-80).
    
    The test exploits Fermat's little theorem:
    If n is prime and gcd(a, n) = 1, then a^(n-1) ≡ 1 (mod n)
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True


def generate_prime(bits: int) -> int:
    """Generate a random prime of approximately 'bits' bits."""
    while True:
        # Generate random odd number
        candidate = random.getrandbits(bits) | (1 << bits - 1) | 1
        
        if is_prime_miller_rabin(candidate):
            return candidate


def generate_keypair(bits: int = 512) -> Tuple[Tuple[int, int], Tuple[int, int, int, int, int]]:
    """
    Generate RSA public and private keypair.
    
    Note: 512 bits is INSECURE. Use 2048+ bits in practice.
    We use small keys here for demonstration speed.
    
    Returns:
        public_key: (n, e)
        private_key: (n, d, p, q, e) - includes p, q for CRT optimization
    """
    # Generate two distinct primes
    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)
    
    while p == q:
        q = generate_prime(bits // 2)
    
    n = p * q
    
    # Euler's totient: φ(n) = (p-1)(q-1)
    phi_n = (p - 1) * (q - 1)
    
    # Public exponent (commonly 65537)
    # Must be coprime with φ(n)
    e = 65537
    
    while gcd(e, phi_n) != 1:
        e += 2
    
    # Private exponent: d ≡ e^(-1) (mod φ(n))
    d = mod_inverse(e, phi_n)
    
    public_key = (n, e)
    private_key = (n, d, p, q, e)
    
    return public_key, private_key


def encrypt(message: int, public_key: Tuple[int, int]) -> int:
    """
    RSA encryption: c = m^e mod n
    
    IMPORTANT: Raw RSA is deterministic and vulnerable to many attacks.
    Always use proper padding (OAEP) in practice!
    """
    n, e = public_key
    
    if message >= n:
        raise ValueError("Message too large for key")
    
    return pow(message, e, n)


def decrypt(ciphertext: int, private_key: Tuple[int, int, int, int, int]) -> int:
    """
    RSA decryption: m = c^d mod n
    
    This uses basic decryption. CRT optimization is faster for large keys.
    """
    n, d, _, _, _ = private_key
    return pow(ciphertext, d, n)


def decrypt_crt(ciphertext: int, private_key: Tuple[int, int, int, int, int]) -> int:
    """
    RSA decryption using Chinese Remainder Theorem.
    
    About 4x faster than standard decryption for large keys.
    
    Instead of m = c^d mod n, we compute:
    m1 = c^(d mod p-1) mod p
    m2 = c^(d mod q-1) mod q
    
    Then combine using CRT.
    """
    n, d, p, q, _ = private_key
    
    # Precompute CRT parameters
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = mod_inverse(q, p)
    
    # Compute partial results
    m1 = pow(ciphertext, dp, p)
    m2 = pow(ciphertext, dq, q)
    
    # Combine using CRT (Garner's formula)
    h = (qinv * (m1 - m2)) % p
    m = m2 + h * q
    
    return m


def sign(message: bytes, private_key: Tuple[int, int, int, int, int]) -> int:
    """
    RSA signature: sign(m) = hash(m)^d mod n
    
    In practice, use PKCS#1 v1.5 or PSS padding.
    This uses a simplified hash-then-sign approach.
    """
    n, d, _, _, _ = private_key
    
    # Hash the message
    h = int.from_bytes(hashlib.sha256(message).digest(), 'big')
    
    # Reduce hash to fit in key
    h = h % n
    
    # Sign: s = h^d mod n
    return pow(h, d, n)


def verify(message: bytes, signature: int, public_key: Tuple[int, int]) -> bool:
    """
    RSA signature verification: h == s^e mod n
    
    Returns True if signature is valid.
    """
    n, e = public_key
    
    # Hash the message
    h = int.from_bytes(hashlib.sha256(message).digest(), 'big')
    h = h % n
    
    # Verify: h' = s^e mod n
    h_prime = pow(signature, e, n)
    
    return h == h_prime


def bytes_to_int(data: bytes) -> int:
    """Convert bytes to integer."""
    return int.from_bytes(data, 'big')


def int_to_bytes(n: int, length: int = None) -> bytes:
    """Convert integer to bytes."""
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, 'big')


# =============================================================================
# PKCS#1 v1.5 Padding (simplified)
# =============================================================================

def pkcs1_pad(message: bytes, key_length: int) -> int:
    """
    PKCS#1 v1.5 padding for encryption.
    
    Format: 0x00 || 0x02 || PS || 0x00 || M
    
    Where PS is at least 8 random non-zero bytes.
    
    WARNING: PKCS#1 v1.5 is vulnerable to Bleichenbacher attacks!
    Use OAEP in practice.
    """
    # Calculate available space
    max_msg_len = key_length - 11  # 2 bytes header + 8 min PS + 1 separator
    
    if len(message) > max_msg_len:
        raise ValueError(f"Message too long. Max {max_msg_len} bytes.")
    
    # Generate random padding (non-zero bytes)
    ps_len = key_length - len(message) - 3
    ps = bytes(random.randint(1, 255) for _ in range(ps_len))
    
    # Build padded message
    padded = b'\x00\x02' + ps + b'\x00' + message
    
    return bytes_to_int(padded)


def pkcs1_unpad(padded_int: int, key_length: int) -> bytes:
    """
    Remove PKCS#1 v1.5 padding.
    
    WARNING: Timing differences in this function enable padding oracle attacks!
    """
    padded = int_to_bytes(padded_int, key_length)
    
    if padded[0] != 0 or padded[1] != 2:
        raise ValueError("Invalid padding")
    
    # Find separator
    sep_idx = padded.find(b'\x00', 2)
    
    if sep_idx < 10:  # At least 8 bytes of PS
        raise ValueError("Invalid padding")
    
    return padded[sep_idx + 1:]


def demo():
    """Demonstrate RSA encryption, decryption, and signing."""
    print("RSA Demonstration")
    print("=" * 60)
    
    # Generate keypair (small for demo - NOT SECURE!)
    print("\nGenerating 512-bit RSA keypair (NOT SECURE - demo only)...")
    public_key, private_key = generate_keypair(512)
    n, e = public_key
    _, d, p, q, _ = private_key
    
    print(f"p = {p}")
    print(f"q = {q}")
    print(f"n = p*q = {n}")
    print(f"e (public exponent) = {e}")
    print(f"d (private exponent) = {d}")
    
    # Encryption/Decryption
    print("\n" + "-" * 40)
    print("Encryption/Decryption Test")
    message = b"Hello, RSA!"
    print(f"Original message: {message}")
    
    # Convert to integer
    m = bytes_to_int(message)
    print(f"As integer: {m}")
    
    # Encrypt
    c = encrypt(m, public_key)
    print(f"Encrypted: {c}")
    
    # Decrypt
    decrypted = decrypt(c, private_key)
    print(f"Decrypted (int): {decrypted}")
    print(f"Decrypted: {int_to_bytes(decrypted)}")
    
    # CRT decryption
    decrypted_crt = decrypt_crt(c, private_key)
    print(f"Decrypted (CRT): {int_to_bytes(decrypted_crt)}")
    
    # Digital Signature
    print("\n" + "-" * 40)
    print("Digital Signature Test")
    message = b"This message is signed by RSA"
    print(f"Message: {message}")
    
    signature = sign(message, private_key)
    print(f"Signature: {signature}")
    
    valid = verify(message, signature, public_key)
    print(f"Signature valid: {valid}")
    
    # Try with tampered message
    tampered = b"This message has been tampered"
    valid_tampered = verify(tampered, signature, public_key)
    print(f"Signature valid for tampered message: {valid_tampered}")
    
    # PKCS#1 Padding Demo
    print("\n" + "-" * 40)
    print("PKCS#1 v1.5 Padding Demo")
    key_len = (n.bit_length() + 7) // 8
    short_msg = b"Hi"
    
    padded = pkcs1_pad(short_msg, key_len)
    print(f"Original: {short_msg}")
    print(f"Padded (int): {padded}")
    
    encrypted = encrypt(padded, public_key)
    decrypted_padded = decrypt(encrypted, private_key)
    recovered = pkcs1_unpad(decrypted_padded, key_len)
    print(f"Recovered: {recovered}")


if __name__ == "__main__":
    demo()
