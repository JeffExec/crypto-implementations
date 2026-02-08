"""
ChaCha20 Stream Cipher Implementation
=====================================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

ChaCha20 is a stream cipher designed by Daniel J. Bernstein.
It's the basis of the ChaCha20-Poly1305 AEAD cipher used in TLS 1.3.

Key features:
- 256-bit key
- 96-bit nonce (or 64-bit in original spec)
- 32-bit counter
- ARX design (Add, Rotate, XOR) - no S-boxes!

The state is a 4x4 matrix of 32-bit words:
    cccc cccc cccc cccc     (constant: "expand 32-byte k")
    kkkk kkkk kkkk kkkk     (key words 0-3)
    kkkk kkkk kkkk kkkk     (key words 4-7)
    bbbb nnnn nnnn nnnn     (block counter, nonce)
"""

import struct


# ChaCha20 constants (ASCII for "expand 32-byte k")
CONSTANTS = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]


def rotl32(x: int, n: int) -> int:
    """32-bit left rotation."""
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


def quarter_round(state: list, a: int, b: int, c: int, d: int) -> None:
    """
    The QuarterRound function - the core of ChaCha20.
    
    This is pure ARX (Add, Rotate, XOR):
    - No S-boxes or lookup tables
    - Constant-time by design
    - Simple and fast
    
    Each quarter round:
    a += b; d ^= a; d <<<= 16
    c += d; b ^= c; b <<<= 12
    a += b; d ^= a; d <<<= 8
    c += d; b ^= c; b <<<= 7
    """
    state[a] = (state[a] + state[b]) & 0xffffffff
    state[d] ^= state[a]
    state[d] = rotl32(state[d], 16)
    
    state[c] = (state[c] + state[d]) & 0xffffffff
    state[b] ^= state[c]
    state[b] = rotl32(state[b], 12)
    
    state[a] = (state[a] + state[b]) & 0xffffffff
    state[d] ^= state[a]
    state[d] = rotl32(state[d], 8)
    
    state[c] = (state[c] + state[d]) & 0xffffffff
    state[b] ^= state[c]
    state[b] = rotl32(state[b], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """
    Generate a single 64-byte keystream block.
    
    The state matrix layout (indices):
    [ 0  1  2  3]   <- constants
    [ 4  5  6  7]   <- key[0:16]
    [ 8  9 10 11]   <- key[16:32]
    [12 13 14 15]   <- counter, nonce
    
    20 rounds = 10 double-rounds
    Each double-round:
    - 4 column quarter-rounds (parallel)
    - 4 diagonal quarter-rounds (parallel)
    """
    # Initialize state
    state = list(CONSTANTS)  # 0-3: constants
    
    # 4-11: key (8 words = 32 bytes)
    state.extend(struct.unpack('<8I', key))
    
    # 12: counter
    state.append(counter & 0xffffffff)
    
    # 13-15: nonce (3 words = 12 bytes)
    state.extend(struct.unpack('<3I', nonce))
    
    # Save initial state for final addition
    initial_state = state.copy()
    
    # 20 rounds (10 double-rounds)
    for _ in range(10):
        # Column rounds (operate on columns)
        quarter_round(state, 0, 4, 8, 12)
        quarter_round(state, 1, 5, 9, 13)
        quarter_round(state, 2, 6, 10, 14)
        quarter_round(state, 3, 7, 11, 15)
        
        # Diagonal rounds (operate on diagonals)
        quarter_round(state, 0, 5, 10, 15)
        quarter_round(state, 1, 6, 11, 12)
        quarter_round(state, 2, 7, 8, 13)
        quarter_round(state, 3, 4, 9, 14)
    
    # Add initial state (prevents invertibility of the block function)
    for i in range(16):
        state[i] = (state[i] + initial_state[i]) & 0xffffffff
    
    # Serialize to bytes
    return struct.pack('<16I', *state)


def chacha20_encrypt(key: bytes, nonce: bytes, plaintext: bytes, counter: int = 0) -> bytes:
    """
    Encrypt/decrypt using ChaCha20.
    
    Stream cipher: XOR plaintext with keystream.
    Same function works for both encryption and decryption!
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")
    
    ciphertext = bytearray()
    
    for i in range(0, len(plaintext), 64):
        # Generate keystream block
        keystream = chacha20_block(key, counter, nonce)
        counter += 1
        
        # XOR with plaintext chunk
        chunk = plaintext[i:i+64]
        for j, byte in enumerate(chunk):
            ciphertext.append(byte ^ keystream[j])
    
    return bytes(ciphertext)


# Decryption is the same as encryption for a stream cipher
chacha20_decrypt = chacha20_encrypt


def demo():
    """Test with RFC 8439 test vector."""
    print("ChaCha20 Test Vector (RFC 8439 Section 2.4.2)")
    print("=" * 50)
    
    # RFC 8439 test vector
    key = bytes.fromhex(
        '000102030405060708090a0b0c0d0e0f'
        '101112131415161718191a1b1c1d1e1f'
    )
    nonce = bytes.fromhex('000000000000004a00000000')
    counter = 1
    
    plaintext = (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, "
        b"sunscreen would be it."
    )
    
    expected_ciphertext = bytes.fromhex(
        '6e2e359a2568f98041ba0728dd0d6981'
        'e97e7aec1d4360c20a27afccfd9fae0b'
        'f91b65c5524733ab8f593dabcd62b357'
        '1639d624e65152ab8f530c359f0861d8'
        '07ca0dbf500d6a6156a38e088a22b65e'
        '52bc514d16ccf806818ce91ab7793736'
        '5af90bbf74a35be6b40b8eedf2785e42'
        '874d'
    )
    
    print(f"Key:       {key.hex()}")
    print(f"Nonce:     {nonce.hex()}")
    print(f"Counter:   {counter}")
    print(f"Plaintext: {plaintext[:50]}...")
    
    ciphertext = chacha20_encrypt(key, nonce, plaintext, counter)
    print(f"\nCiphertext: {ciphertext.hex()[:64]}...")
    print(f"Expected:   {expected_ciphertext.hex()[:64]}...")
    print(f"Match:      {ciphertext == expected_ciphertext}")
    
    # Verify roundtrip
    decrypted = chacha20_decrypt(key, nonce, ciphertext, counter)
    print(f"\nDecrypted:  {decrypted}")
    print(f"Roundtrip:  {decrypted == plaintext}")


if __name__ == "__main__":
    demo()
