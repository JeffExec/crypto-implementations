"""
SHA-256 Implementation
======================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

SHA-256 is part of the SHA-2 family designed by the NSA.
It produces a 256-bit (32-byte) hash.

Structure:
1. Message padding
2. Parse into 512-bit blocks
3. Initialize hash values (first 32 bits of fractional parts of sqrt of first 8 primes)
4. Process each block through 64 rounds
5. Output concatenation of hash values

Key concepts:
- Merkle-Damgård construction
- Davies-Meyer compression function
- Bitwise operations: AND, OR, XOR, NOT, rotations

Properties:
- Pre-image resistance: Given h, hard to find m where H(m) = h
- Second pre-image resistance: Given m1, hard to find m2 ≠ m1 where H(m1) = H(m2)
- Collision resistance: Hard to find any m1 ≠ m2 where H(m1) = H(m2)
"""

import struct


# Initial hash values (first 32 bits of fractional parts of square roots of first 8 primes)
H_INITIAL = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]

# Round constants (first 32 bits of fractional parts of cube roots of first 64 primes)
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]


def rotr(x: int, n: int) -> int:
    """32-bit right rotation."""
    return ((x >> n) | (x << (32 - n))) & 0xffffffff


def shr(x: int, n: int) -> int:
    """32-bit right shift."""
    return x >> n


def ch(x: int, y: int, z: int) -> int:
    """
    Choice function: if x then y else z (bitwise).
    Used in SHA-256 rounds.
    """
    return (x & y) ^ (~x & z)


def maj(x: int, y: int, z: int) -> int:
    """
    Majority function: majority of bits at each position.
    Used in SHA-256 rounds.
    """
    return (x & y) ^ (x & z) ^ (y & z)


def sigma0(x: int) -> int:
    """
    Σ0 function for SHA-256.
    σ₀(x) = ROTR²(x) ⊕ ROTR¹³(x) ⊕ ROTR²²(x)
    """
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)


def sigma1(x: int) -> int:
    """
    Σ1 function for SHA-256.
    σ₁(x) = ROTR⁶(x) ⊕ ROTR¹¹(x) ⊕ ROTR²⁵(x)
    """
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)


def gamma0(x: int) -> int:
    """
    γ0 function for message schedule.
    γ₀(x) = ROTR⁷(x) ⊕ ROTR¹⁸(x) ⊕ SHR³(x)
    """
    return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)


def gamma1(x: int) -> int:
    """
    γ1 function for message schedule.
    γ₁(x) = ROTR¹⁷(x) ⊕ ROTR¹⁹(x) ⊕ SHR¹⁰(x)
    """
    return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)


def pad_message(message: bytes) -> bytes:
    """
    Pad message according to SHA-256 specification.
    
    Padding format:
    1. Append bit '1' (0x80 byte)
    2. Append zeros until length ≡ 448 (mod 512)
    3. Append original length as 64-bit big-endian integer
    
    Result is always a multiple of 512 bits (64 bytes).
    """
    msg_len = len(message)
    msg_bits = msg_len * 8
    
    # Add '1' bit and padding zeros
    message += b'\x80'
    
    # Pad to 56 bytes mod 64 (448 bits mod 512)
    # This leaves room for the 8-byte length
    while (len(message) % 64) != 56:
        message += b'\x00'
    
    # Append original length as 64-bit big-endian
    message += struct.pack('>Q', msg_bits)
    
    return message


def process_block(block: bytes, H: list) -> list:
    """
    Process a single 512-bit (64-byte) block.
    
    1. Prepare message schedule W[0..63]
    2. Initialize working variables a,b,c,d,e,f,g,h
    3. Run 64 rounds of compression
    4. Add compressed chunk to hash state
    """
    # Parse block into 16 32-bit words
    W = list(struct.unpack('>16I', block))
    
    # Extend to 64 words
    for i in range(16, 64):
        W.append((gamma1(W[i-2]) + W[i-7] + gamma0(W[i-15]) + W[i-16]) & 0xffffffff)
    
    # Initialize working variables
    a, b, c, d, e, f, g, h = H
    
    # 64 rounds
    for i in range(64):
        # Calculate temp values
        T1 = (h + sigma1(e) + ch(e, f, g) + K[i] + W[i]) & 0xffffffff
        T2 = (sigma0(a) + maj(a, b, c)) & 0xffffffff
        
        # Update working variables
        h = g
        g = f
        f = e
        e = (d + T1) & 0xffffffff
        d = c
        c = b
        b = a
        a = (T1 + T2) & 0xffffffff
    
    # Add to hash state
    return [
        (H[0] + a) & 0xffffffff,
        (H[1] + b) & 0xffffffff,
        (H[2] + c) & 0xffffffff,
        (H[3] + d) & 0xffffffff,
        (H[4] + e) & 0xffffffff,
        (H[5] + f) & 0xffffffff,
        (H[6] + g) & 0xffffffff,
        (H[7] + h) & 0xffffffff,
    ]


def sha256(message: bytes) -> bytes:
    """
    Compute SHA-256 hash of message.
    
    Returns 32-byte hash.
    """
    # Pad message
    padded = pad_message(message)
    
    # Initialize hash state
    H = H_INITIAL.copy()
    
    # Process each 64-byte block
    for i in range(0, len(padded), 64):
        block = padded[i:i+64]
        H = process_block(block, H)
    
    # Produce final hash
    return struct.pack('>8I', *H)


def sha256_hex(message: bytes) -> str:
    """Return SHA-256 hash as hex string."""
    return sha256(message).hex()


class SHA256:
    """
    Streaming SHA-256 implementation.
    
    Allows hashing data incrementally:
        h = SHA256()
        h.update(b"Hello, ")
        h.update(b"World!")
        digest = h.digest()
    """
    
    def __init__(self):
        self.H = H_INITIAL.copy()
        self.buffer = b''
        self.length = 0
    
    def update(self, data: bytes) -> 'SHA256':
        """Add data to the hash."""
        self.buffer += data
        self.length += len(data)
        
        # Process complete blocks
        while len(self.buffer) >= 64:
            block = self.buffer[:64]
            self.buffer = self.buffer[64:]
            self.H = process_block(block, self.H)
        
        return self
    
    def digest(self) -> bytes:
        """Finalize and return the hash."""
        # Work on a copy to allow further updates
        H = self.H.copy()
        
        # Pad remaining buffer
        msg_bits = self.length * 8
        buffer = self.buffer + b'\x80'
        
        # Pad to 56 bytes mod 64
        while (len(buffer) % 64) != 56:
            buffer += b'\x00'
        
        # Append length
        buffer += struct.pack('>Q', msg_bits)
        
        # Process remaining blocks
        for i in range(0, len(buffer), 64):
            H = process_block(buffer[i:i+64], H)
        
        return struct.pack('>8I', *H)
    
    def hexdigest(self) -> str:
        """Return hash as hex string."""
        return self.digest().hex()


def demo():
    """Demonstrate SHA-256 with test vectors."""
    import hashlib
    
    print("SHA-256 Implementation Demo")
    print("=" * 60)
    
    test_vectors = [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        (b"The quick brown fox jumps over the lazy dog",
         "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"),
    ]
    
    print("\nTest Vectors:")
    print("-" * 60)
    
    for msg, expected in test_vectors:
        result = sha256_hex(msg)
        stdlib_result = hashlib.sha256(msg).hexdigest()
        
        display_msg = msg if len(msg) <= 30 else msg[:30] + b'...'
        print(f"\nMessage: {display_msg}")
        print(f"Our SHA-256:  {result}")
        print(f"Expected:     {expected}")
        print(f"stdlib:       {stdlib_result}")
        print(f"Match:        {result == expected}")
    
    # Streaming demo
    print("\n" + "-" * 60)
    print("Streaming Demo:")
    
    h = SHA256()
    h.update(b"Hello, ")
    h.update(b"World!")
    result = h.hexdigest()
    
    expected = hashlib.sha256(b"Hello, World!").hexdigest()
    print(f"Streaming result: {result}")
    print(f"Expected:         {expected}")
    print(f"Match:            {result == expected}")
    
    # Explain the construction
    print("\n" + "-" * 60)
    print("SHA-256 Construction Details:")
    print("""
    SHA-256 uses the Merkle-Damgård construction:
    
    ┌─────────┐   ┌─────────┐   ┌─────────┐
    │ Block 1 │   │ Block 2 │   │ Block n │
    └────┬────┘   └────┬────┘   └────┬────┘
         │             │             │
    ┌────▼────┐   ┌────▼────┐   ┌────▼────┐
    │ f(H,B)  │──►│ f(H,B)  │──►│ f(H,B)  │──► Hash
    └─────────┘   └─────────┘   └─────────┘
         ▲
         │
    Initial H
    
    Where f is the compression function.
    
    This construction has a known weakness: length extension attacks.
    (See attacks/length_extension.py)
    """)


if __name__ == "__main__":
    demo()
