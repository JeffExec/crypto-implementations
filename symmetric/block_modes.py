"""
Block Cipher Modes of Operation
===============================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

Block ciphers operate on fixed-size blocks. Modes of operation
define how to encrypt data larger than one block.

Modes implemented:
- ECB (Electronic Codebook) - INSECURE, for demonstration only
- CBC (Cipher Block Chaining) - Requires IV, vulnerable to padding oracle
- CTR (Counter) - Turns block cipher into stream cipher
- GCM concepts (Galois/Counter Mode) - AEAD, provides authentication

Key concepts:
- IV (Initialization Vector): Random value for CBC
- Nonce: Number used once for CTR/GCM
- Authentication tag: Integrity check for AEAD modes
"""

import os
import struct
from aes import aes_encrypt_block, aes_decrypt_block


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    PKCS#7 padding: Add n bytes of value n.
    
    Example (block_size=16):
    - 13 bytes -> add 3 bytes of 0x03
    - 16 bytes -> add 16 bytes of 0x10 (full block!)
    
    Always adds padding, even if data is already block-aligned.
    """
    padding_len = block_size - (len(data) % block_size)
    return data + bytes([padding_len] * padding_len)


def pkcs7_unpad(data: bytes) -> bytes:
    """
    Remove PKCS#7 padding.
    
    WARNING: This naive implementation is vulnerable to padding oracle attacks!
    In production, use constant-time comparison.
    """
    if not data:
        raise ValueError("Empty data")
    
    padding_len = data[-1]
    
    if padding_len == 0 or padding_len > 16:
        raise ValueError("Invalid padding")
    
    # Verify all padding bytes (VULNERABLE to timing attacks!)
    for i in range(padding_len):
        if data[-(i+1)] != padding_len:
            raise ValueError("Invalid padding")
    
    return data[:-padding_len]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


# =============================================================================
# ECB Mode (Electronic Codebook) - INSECURE!
# =============================================================================

def ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    ECB encryption - NEVER USE IN PRACTICE!
    
    Problem: Identical plaintext blocks produce identical ciphertext blocks.
    This leaks patterns in the data (see the ECB penguin).
    
    Structure:
    P1 -> [E] -> C1
    P2 -> [E] -> C2
    ...
    """
    plaintext = pkcs7_pad(plaintext)
    ciphertext = b''
    
    for i in range(0, len(plaintext), 16):
        block = plaintext[i:i+16]
        ciphertext += aes_encrypt_block(block, key)
    
    return ciphertext


def ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """ECB decryption."""
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext must be multiple of 16 bytes")
    
    plaintext = b''
    
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        plaintext += aes_decrypt_block(block, key)
    
    return pkcs7_unpad(plaintext)


# =============================================================================
# CBC Mode (Cipher Block Chaining)
# =============================================================================

def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes = None) -> tuple:
    """
    CBC encryption with random IV.
    
    Structure:
    P1 XOR IV -> [E] -> C1
    P2 XOR C1 -> [E] -> C2
    ...
    
    Properties:
    - Each ciphertext block depends on all previous plaintext blocks
    - Requires random IV (never reuse!)
    - Sequential encryption (can't parallelize)
    - Vulnerable to padding oracle attacks if error messages differ
    """
    if iv is None:
        iv = os.urandom(16)
    elif len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    
    plaintext = pkcs7_pad(plaintext)
    ciphertext = b''
    prev_block = iv
    
    for i in range(0, len(plaintext), 16):
        block = plaintext[i:i+16]
        # XOR with previous ciphertext (or IV for first block)
        block = xor_bytes(block, prev_block)
        encrypted = aes_encrypt_block(block, key)
        ciphertext += encrypted
        prev_block = encrypted
    
    return iv, ciphertext


def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    CBC decryption.
    
    Structure:
    C1 -> [D] -> XOR IV -> P1
    C2 -> [D] -> XOR C1 -> P2
    ...
    
    Note: Decryption CAN be parallelized (unlike encryption)!
    """
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext must be multiple of 16 bytes")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    
    plaintext = b''
    prev_block = iv
    
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        decrypted = aes_decrypt_block(block, key)
        # XOR with previous ciphertext (or IV for first block)
        plaintext += xor_bytes(decrypted, prev_block)
        prev_block = block
    
    return pkcs7_unpad(plaintext)


# =============================================================================
# CTR Mode (Counter)
# =============================================================================

def ctr_encrypt(plaintext: bytes, key: bytes, nonce: bytes = None) -> tuple:
    """
    CTR encryption - turns block cipher into stream cipher.
    
    Structure:
    Nonce||Counter1 -> [E] -> K1 XOR P1 -> C1
    Nonce||Counter2 -> [E] -> K2 XOR P2 -> C2
    ...
    
    Properties:
    - No padding needed (stream cipher)
    - Fully parallelizable (both encrypt and decrypt)
    - Random access: can decrypt any block independently
    - NEVER reuse nonce with same key!
    - Doesn't provide authentication (use GCM for that)
    
    Nonce format: 8-byte nonce + 8-byte counter (64-bit)
    """
    if nonce is None:
        nonce = os.urandom(8)
    elif len(nonce) != 8:
        raise ValueError("Nonce must be 8 bytes")
    
    ciphertext = bytearray()
    counter = 0
    
    for i in range(0, len(plaintext), 16):
        # Build counter block: nonce || counter
        counter_block = nonce + struct.pack('>Q', counter)
        
        # Generate keystream
        keystream = aes_encrypt_block(counter_block, key)
        
        # XOR with plaintext
        chunk = plaintext[i:i+16]
        for j, byte in enumerate(chunk):
            ciphertext.append(byte ^ keystream[j])
        
        counter += 1
    
    return nonce, bytes(ciphertext)


def ctr_decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    CTR decryption - identical to encryption!
    
    XOR is its own inverse: P XOR K XOR K = P
    """
    _, plaintext = ctr_encrypt(ciphertext, key, nonce)
    return plaintext


# =============================================================================
# GCM Concepts (Galois/Counter Mode)
# =============================================================================
"""
GCM (Galois/Counter Mode) - AEAD Cipher
======================================

GCM combines CTR mode encryption with GHASH authentication.

Structure:
1. Generate keystream using CTR mode
2. Encrypt plaintext with keystream
3. Compute authentication tag using GHASH over:
   - Additional authenticated data (AAD)
   - Ciphertext
   - Lengths

Key concepts:

GHASH: Polynomial multiplication in GF(2^128)
- Uses a hash key H = AES_K(0^128)
- Authenticates AAD and ciphertext
- Tag = GHASH(H, AAD || Ciphertext || Lengths) XOR E_K(J0)

Why GCM is important:
1. Authenticated encryption - detects tampering
2. Additional data - can authenticate headers without encrypting
3. Parallelizable - both encryption and authentication
4. Single pass - efficient hardware implementation

Nonce reuse in GCM is CATASTROPHIC:
- Reveals XOR of plaintexts
- Allows forgery of valid tags
- Always use unique nonces!

A proper GCM implementation requires:
- GHASH (GF(2^128) multiplication)
- Proper nonce handling (usually 96 bits + 32-bit counter)
- Constant-time implementation to prevent timing attacks

Below is a simplified conceptual implementation.
For production, use a library (cryptography, libsodium, etc.)
"""

def ghash_multiply(x: bytes, h: bytes) -> bytes:
    """
    Multiply two 128-bit numbers in GF(2^128).
    
    This is SIMPLIFIED and NOT constant-time!
    Real implementations use lookup tables or special instructions (PCLMULQDQ).
    
    The irreducible polynomial is x^128 + x^7 + x^2 + x + 1.
    """
    # Convert to integers (big-endian)
    x_int = int.from_bytes(x, 'big')
    h_int = int.from_bytes(h, 'big')
    
    # R = 2^128 + 2^7 + 2^2 + 2^1 + 2^0 (reduction polynomial)
    R = 0xe1 << 120
    
    result = 0
    
    for i in range(128):
        if h_int & (1 << (127 - i)):
            result ^= x_int
        
        # Check if we need to reduce
        carry = x_int & 1
        x_int >>= 1
        if carry:
            x_int ^= R
    
    return result.to_bytes(16, 'big')


def simple_gcm_encrypt(plaintext: bytes, key: bytes, nonce: bytes, aad: bytes = b'') -> tuple:
    """
    Simplified GCM encryption (CONCEPTUAL - not secure!).
    
    Real GCM is more complex. This shows the basic structure.
    
    Returns: (ciphertext, tag)
    """
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")
    
    # Compute hash key H = AES(K, 0^128)
    h = aes_encrypt_block(b'\x00' * 16, key)
    
    # Initial counter J0 = nonce || 0^31 || 1
    j0 = nonce + b'\x00\x00\x00\x01'
    
    # Encrypt using CTR mode (starting at counter 2)
    ciphertext = bytearray()
    counter = 2
    
    for i in range(0, len(plaintext), 16):
        counter_block = nonce + struct.pack('>I', counter)
        keystream = aes_encrypt_block(counter_block, key)
        
        chunk = plaintext[i:i+16]
        for j, byte in enumerate(chunk):
            ciphertext.append(byte ^ keystream[j])
        
        counter += 1
    
    ciphertext = bytes(ciphertext)
    
    # Compute GHASH
    # GHASH(H, AAD || pad || C || pad || len(AAD) || len(C))
    
    def pad_to_16(data):
        if len(data) % 16 == 0:
            return data
        return data + b'\x00' * (16 - len(data) % 16)
    
    # Build GHASH input
    ghash_input = pad_to_16(aad) + pad_to_16(ciphertext)
    ghash_input += struct.pack('>Q', len(aad) * 8)  # Length in bits
    ghash_input += struct.pack('>Q', len(ciphertext) * 8)
    
    # Compute GHASH
    tag = b'\x00' * 16
    for i in range(0, len(ghash_input), 16):
        block = ghash_input[i:i+16]
        tag = xor_bytes(tag, block)
        tag = ghash_multiply(tag, h)
    
    # Final tag = GHASH XOR E(K, J0)
    tag = xor_bytes(tag, aes_encrypt_block(j0, key))
    
    return ciphertext, tag


def demo():
    """Demonstrate block cipher modes."""
    key = b'0123456789ABCDEF'  # 16 bytes for AES-128
    plaintext = b'Hello, World! This is a test message for block cipher modes.'
    
    print("Block Cipher Modes Demo")
    print("=" * 60)
    print(f"Plaintext: {plaintext}")
    print(f"Key: {key}")
    print()
    
    # ECB (INSECURE!)
    print("ECB Mode (INSECURE - for demonstration only)")
    print("-" * 40)
    ecb_ct = ecb_encrypt(plaintext, key)
    ecb_pt = ecb_decrypt(ecb_ct, key)
    print(f"Ciphertext: {ecb_ct.hex()[:64]}...")
    print(f"Decrypted: {ecb_pt}")
    print()
    
    # CBC
    print("CBC Mode")
    print("-" * 40)
    iv, cbc_ct = cbc_encrypt(plaintext, key)
    cbc_pt = cbc_decrypt(cbc_ct, key, iv)
    print(f"IV: {iv.hex()}")
    print(f"Ciphertext: {cbc_ct.hex()[:64]}...")
    print(f"Decrypted: {cbc_pt}")
    print()
    
    # CTR
    print("CTR Mode")
    print("-" * 40)
    nonce, ctr_ct = ctr_encrypt(plaintext, key)
    ctr_pt = ctr_decrypt(ctr_ct, key, nonce)
    print(f"Nonce: {nonce.hex()}")
    print(f"Ciphertext: {ctr_ct.hex()[:64]}...")
    print(f"Decrypted: {ctr_pt}")
    print()
    
    # Show ECB pattern leakage
    print("ECB Pattern Leakage Demo")
    print("-" * 40)
    repeated = b'YELLOW SUBMARINE' * 4  # Same 16-byte block repeated
    ecb_repeated = ecb_encrypt(repeated, key)
    print(f"Plaintext: {repeated}")
    print(f"Ciphertext blocks (should be identical for ECB!):")
    for i in range(0, 64, 16):
        print(f"  Block {i//16}: {ecb_repeated[i:i+16].hex()}")


if __name__ == "__main__":
    demo()
