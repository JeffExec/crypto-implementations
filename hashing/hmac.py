"""
HMAC (Hash-based Message Authentication Code) Implementation
============================================================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

HMAC provides message authentication using a hash function and secret key.
It's defined in RFC 2104.

HMAC(K, m) = H((K' ⊕ opad) || H((K' ⊕ ipad) || m))

Where:
- K' is key padded/hashed to block size
- opad = 0x5c repeated (outer padding)
- ipad = 0x36 repeated (inner padding)
- H is the hash function

Why HMAC instead of H(key || message)?
- Naive H(key || message) is vulnerable to length extension attacks
- H(message || key) has other weaknesses
- HMAC is provably secure under certain assumptions about H

Properties:
- Authenticity: Only someone with the key can create valid MAC
- Integrity: Any modification to message invalidates MAC
- No non-repudiation: Anyone with key can create MAC
"""

from sha256 import sha256, SHA256


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """
    Compute HMAC-SHA256.
    
    Algorithm:
    1. If key > block_size, hash it: K' = H(key)
    2. If key < block_size, pad with zeros: K' = key || 0x00...
    3. Compute inner hash: H((K' ⊕ ipad) || message)
    4. Compute outer hash: H((K' ⊕ opad) || inner_hash)
    """
    block_size = 64  # SHA-256 block size in bytes
    
    # Step 1 & 2: Normalize key to block size
    if len(key) > block_size:
        key = sha256(key)  # Hash long keys
    
    if len(key) < block_size:
        key = key + b'\x00' * (block_size - len(key))  # Pad short keys
    
    # Create padded keys
    o_key_pad = bytes(k ^ 0x5c for k in key)  # Outer padding
    i_key_pad = bytes(k ^ 0x36 for k in key)  # Inner padding
    
    # Inner hash: H(i_key_pad || message)
    inner_hash = sha256(i_key_pad + message)
    
    # Outer hash: H(o_key_pad || inner_hash)
    return sha256(o_key_pad + inner_hash)


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    """Return HMAC-SHA256 as hex string."""
    return hmac_sha256(key, message).hex()


class HMAC:
    """
    Streaming HMAC implementation.
    
    Allows computing HMAC incrementally:
        h = HMAC(key)
        h.update(b"Hello, ")
        h.update(b"World!")
        mac = h.digest()
    """
    
    def __init__(self, key: bytes, hash_func=SHA256, block_size: int = 64):
        self.block_size = block_size
        self.hash_func = hash_func
        
        # Normalize key
        if len(key) > block_size:
            key = hash_func().update(key).digest()
        if len(key) < block_size:
            key = key + b'\x00' * (block_size - len(key))
        
        self.key = key
        
        # Create padded keys
        self.o_key_pad = bytes(k ^ 0x5c for k in key)
        self.i_key_pad = bytes(k ^ 0x36 for k in key)
        
        # Initialize inner hash with i_key_pad
        self.inner = hash_func()
        self.inner.update(self.i_key_pad)
    
    def update(self, data: bytes) -> 'HMAC':
        """Add data to the HMAC."""
        self.inner.update(data)
        return self
    
    def digest(self) -> bytes:
        """Finalize and return the MAC."""
        inner_hash = self.inner.digest()
        
        # Outer hash: H(o_key_pad || inner_hash)
        outer = self.hash_func()
        outer.update(self.o_key_pad + inner_hash)
        return outer.digest()
    
    def hexdigest(self) -> str:
        """Return MAC as hex string."""
        return self.digest().hex()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """
    Compare two byte strings in constant time.
    
    CRITICAL: Normal comparison leaks timing information!
    if mac == expected_mac: ...  # INSECURE!
    
    An attacker can measure response time to learn:
    - If first byte matches, takes slightly longer
    - If first two bytes match, even longer
    - etc.
    
    This allows byte-by-byte guessing of the MAC.
    
    Constant-time comparison always takes the same time
    regardless of where the strings differ.
    """
    if len(a) != len(b):
        return False
    
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    
    return result == 0


def verify_hmac(key: bytes, message: bytes, mac: bytes) -> bool:
    """
    Verify an HMAC using constant-time comparison.
    
    Always use this instead of: computed_mac == provided_mac
    """
    computed = hmac_sha256(key, message)
    return constant_time_compare(computed, mac)


def demo():
    """Demonstrate HMAC with test vectors."""
    import hmac as stdlib_hmac
    import hashlib
    
    print("HMAC-SHA256 Implementation Demo")
    print("=" * 60)
    
    # RFC 4231 test vectors
    test_vectors = [
        # (key, data, expected)
        (
            bytes.fromhex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'),
            b'Hi There',
            'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'
        ),
        (
            b'Jefe',
            b'what do ya want for nothing?',
            '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'
        ),
        (
            bytes.fromhex('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
            bytes.fromhex('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'),
            '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'
        ),
    ]
    
    print("\nTest Vectors (RFC 4231):")
    print("-" * 60)
    
    for i, (key, data, expected) in enumerate(test_vectors, 1):
        result = hmac_sha256_hex(key, data)
        stdlib_result = stdlib_hmac.new(key, data, hashlib.sha256).hexdigest()
        
        print(f"\nTest Vector {i}:")
        print(f"  Key:      {key[:20]}{'...' if len(key) > 20 else ''}")
        print(f"  Data:     {data[:20]}{'...' if len(data) > 20 else ''}")
        print(f"  Our HMAC: {result}")
        print(f"  Expected: {expected}")
        print(f"  stdlib:   {stdlib_result}")
        print(f"  Match:    {result == expected}")
    
    # Streaming demo
    print("\n" + "-" * 60)
    print("Streaming Demo:")
    
    key = b'secret_key'
    h = HMAC(key)
    h.update(b"Hello, ")
    h.update(b"World!")
    result = h.hexdigest()
    
    expected = stdlib_hmac.new(key, b"Hello, World!", hashlib.sha256).hexdigest()
    print(f"Streaming result: {result}")
    print(f"Expected:         {expected}")
    print(f"Match:            {result == expected}")
    
    # Verification demo
    print("\n" + "-" * 60)
    print("MAC Verification Demo:")
    
    key = b'my_secret_key'
    message = b'Important message'
    
    # Create MAC
    mac = hmac_sha256(key, message)
    print(f"Message: {message}")
    print(f"MAC: {mac.hex()}")
    
    # Verify correct message
    valid = verify_hmac(key, message, mac)
    print(f"\nValid MAC for original message: {valid}")
    
    # Verify tampered message
    tampered = b'Important messagE'  # Changed last char
    valid_tampered = verify_hmac(key, tampered, mac)
    print(f"Valid MAC for tampered message: {valid_tampered}")
    
    # Verify with wrong key
    valid_wrong_key = verify_hmac(b'wrong_key', message, mac)
    print(f"Valid MAC with wrong key: {valid_wrong_key}")
    
    # Why HMAC
    print("\n" + "-" * 60)
    print("Why use HMAC instead of H(key || message)?")
    print("""
    Naive approaches are insecure:
    
    H(key || message):
        - Vulnerable to length extension attacks
        - Attacker can compute H(key || message || padding || extension)
          without knowing the key!
    
    H(message || key):
        - Vulnerable if hash has collision weaknesses
        - Attacker with collision can forge MACs
    
    H(key || message || key):
        - Better, but still has subtle weaknesses
    
    HMAC:
        - Provably secure if hash is a PRF
        - Double hashing prevents length extension
        - ipad/opad create domain separation
        - Well-analyzed, standardized construction
    """)


if __name__ == "__main__":
    demo()
