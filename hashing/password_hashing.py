"""
Password Hashing Concepts
=========================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

Password hashing is fundamentally different from cryptographic hashing!

Goals:
1. Slow down brute-force attacks
2. Prevent rainbow table attacks
3. Make GPU/ASIC attacks expensive

Key concepts:
- Salt: Random value added to password (prevents rainbow tables)
- Work factor: Tunable slowness (iterations/memory/parallelism)
- Memory-hard: Requires significant RAM (defeats GPUs)

Common algorithms:
- bcrypt: Based on Blowfish, CPU-hard, limited password length
- scrypt: Memory-hard, configurable CPU/memory trade-off
- Argon2: Winner of PHC (2015), best current choice

NEVER use:
- Plain SHA-256/MD5 for passwords
- Fast hashes (SHA-1, SHA-256, MD5)
- Custom password schemes
"""

import os
import struct
import hashlib
import hmac as hmac_stdlib
from typing import Tuple


# =============================================================================
# PBKDF2 (Password-Based Key Derivation Function 2)
# =============================================================================

def pbkdf2_sha256(password: bytes, salt: bytes, iterations: int, dk_length: int = 32) -> bytes:
    """
    PBKDF2 with HMAC-SHA256.
    
    PBKDF2(P, S, c, dkLen) = T1 || T2 || ... || Tn
    
    Where:
    Ti = F(P, S, c, i)
    F(P, S, c, i) = U1 ^ U2 ^ ... ^ Uc
    U1 = HMAC(P, S || INT(i))
    U2 = HMAC(P, U1)
    ...
    
    The iteration count c is the work factor (higher = slower = more secure).
    NIST recommends at least 10,000 iterations (2023).
    """
    dk = b''
    block_num = 1
    
    while len(dk) < dk_length:
        # F(Password, Salt, iterations, block_num)
        # First iteration: U1 = HMAC(P, S || INT(block))
        u = hmac_stdlib.new(password, salt + struct.pack('>I', block_num), hashlib.sha256).digest()
        result = u
        
        # Subsequent iterations: Ui = HMAC(P, U_{i-1})
        for _ in range(iterations - 1):
            u = hmac_stdlib.new(password, u, hashlib.sha256).digest()
            # XOR all iterations together
            result = bytes(a ^ b for a, b in zip(result, u))
        
        dk += result
        block_num += 1
    
    return dk[:dk_length]


# =============================================================================
# bcrypt Concepts (Simplified)
# =============================================================================
"""
bcrypt Overview
==============

bcrypt is based on the Blowfish cipher but modified for password hashing:

1. EksBlowfishSetup(cost, salt, password):
   - Initialize Blowfish state with expensive key schedule
   - Cost factor determines iterations (2^cost)

2. Hash = Encrypt "OrpheanBeholderScryDoubt" using bcrypt

Properties:
- Cost factor: 2^cost iterations (typically 10-14)
- 128-bit salt
- Fixed output format: $2b$cost$salt+hash
- 72-byte password limit (truncates longer passwords!)

Example hash: $2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW

Limitations:
- 72-byte password limit
- CPU-only hardness (GPUs still effective with enough money)
- No memory-hardness

For new applications, prefer Argon2.
"""


def simulate_bcrypt_structure():
    """Demonstrate bcrypt hash structure (conceptual only)."""
    print("bcrypt Hash Structure:")
    print("-" * 40)
    example = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
    
    parts = example.split('$')
    print(f"Full hash: {example}")
    print(f"  Algorithm: {parts[1]} (2b = bcrypt)")
    print(f"  Cost:      {parts[2]} (2^12 = 4096 iterations)")
    print(f"  Salt:      {parts[3][:22]} (22 chars, base64)")
    print(f"  Hash:      {parts[3][22:]} (31 chars, base64)")


# =============================================================================
# scrypt Concepts
# =============================================================================
"""
scrypt Overview
==============

scrypt is memory-hard, making it expensive to parallelize on GPUs/ASICs.

Parameters:
- N: CPU/memory cost (must be power of 2, typically 2^14 to 2^20)
- r: Block size (typically 8)
- p: Parallelization factor (typically 1)

Memory required ≈ 128 * N * r bytes

Algorithm:
1. B = PBKDF2(P, S, 1, p * 128 * r)
2. For each block in B:
   - B[i] = ROMix(B[i], N)  # Memory-hard function
3. Return PBKDF2(P, B, 1, dkLen)

ROMix creates a large array in memory and accesses it pseudo-randomly,
making it impossible to compute without the full memory.
"""

def scrypt_romix_concept(block: bytes, N: int, r: int) -> bytes:
    """
    Simplified ROMix concept (not a real implementation).
    
    The key insight: we build a large array V, then access it
    in a data-dependent pattern. This requires keeping V in memory.
    """
    # In real scrypt:
    # 1. V[0] = block
    # 2. For i = 1 to N-1: V[i] = BlockMix(V[i-1])
    # 3. X = V[N-1]
    # 4. For i = 0 to N-1:
    #    j = X mod N  # Data-dependent index!
    #    X = BlockMix(X XOR V[j])
    # 5. Return X
    
    # This data-dependent access pattern requires keeping all of V in RAM.
    # GPUs/ASICs can't easily trade memory for time.
    
    print(f"scrypt with N={N} would require ~{128 * N * r // 1024}KB of RAM")
    return block  # Placeholder


# =============================================================================
# Argon2 Concepts
# =============================================================================
"""
Argon2 Overview
==============

Winner of the Password Hashing Competition (2015). Three variants:
- Argon2d: Data-dependent memory access (faster, but side-channel risk)
- Argon2i: Data-independent access (safer against side channels)
- Argon2id: Hybrid (recommended for passwords)

Parameters:
- t: Time cost (iterations)
- m: Memory cost (KB)
- p: Parallelism (threads)

Algorithm (simplified):
1. Initialize memory matrix B[p][m/p]
2. Fill matrix using compression function G
3. Iterate t times, updating matrix
4. Output = compress(final row)

Key innovations:
- Truly memory-hard (unlike bcrypt)
- Tunable parallelism (unlike scrypt)
- Side-channel resistant mode (Argon2i/Argon2id)
- No weird limits (unlike bcrypt's 72-byte limit)

Recommended parameters (2023):
- Argon2id with m=64MB, t=3, p=4 (for interactive login)
- Argon2id with m=1GB, t=1, p=4 (for high-security)
"""


def password_hash_demo():
    """Demonstrate password hashing concepts."""
    print("Password Hashing Concepts Demo")
    print("=" * 60)
    
    password = b"correct horse battery staple"
    
    # PBKDF2 demonstration
    print("\nPBKDF2-SHA256:")
    print("-" * 40)
    
    salt = os.urandom(16)
    iterations = 100000
    
    print(f"Password: {password}")
    print(f"Salt: {salt.hex()}")
    print(f"Iterations: {iterations}")
    
    derived_key = pbkdf2_sha256(password, salt, iterations)
    print(f"Derived key: {derived_key.hex()}")
    
    # Verify against hashlib
    stdlib_key = hashlib.pbkdf2_hmac('sha256', password, salt, iterations)
    print(f"stdlib key:  {stdlib_key.hex()}")
    print(f"Match: {derived_key == stdlib_key}")
    
    # Timing comparison
    print("\nIteration Count Impact:")
    print("-" * 40)
    
    import time
    for iters in [1000, 10000, 100000]:
        start = time.time()
        pbkdf2_sha256(password, salt, iters)
        elapsed = time.time() - start
        print(f"  {iters:>6} iterations: {elapsed*1000:.1f}ms")
    
    # Salt importance
    print("\n" + "=" * 60)
    print("Why Salt Matters:")
    print("-" * 40)
    
    # Without salt (BAD!)
    hash1 = hashlib.sha256(password).hexdigest()
    hash2 = hashlib.sha256(password).hexdigest()
    print(f"Without salt (INSECURE):")
    print(f"  Hash of password: {hash1[:32]}...")
    print(f"  Same password:    {hash2[:32]}...")
    print(f"  Identical hashes allow rainbow tables!")
    
    # With salt (GOOD!)
    salt1 = os.urandom(16)
    salt2 = os.urandom(16)
    hash1 = hashlib.sha256(salt1 + password).hexdigest()
    hash2 = hashlib.sha256(salt2 + password).hexdigest()
    print(f"\nWith unique salts (BETTER):")
    print(f"  Salt 1: {salt1.hex()}")
    print(f"  Hash 1: {hash1[:32]}...")
    print(f"  Salt 2: {salt2.hex()}")
    print(f"  Hash 2: {hash2[:32]}...")
    print(f"  Different hashes - no rainbow tables!")
    
    # bcrypt structure
    print("\n" + "=" * 60)
    simulate_bcrypt_structure()
    
    # Algorithm comparison
    print("\n" + "=" * 60)
    print("Password Hashing Algorithm Comparison:")
    print("-" * 60)
    print("""
    Algorithm | CPU-Hard | Memory-Hard | Side-Channel Safe | Password Limit
    ----------|----------|-------------|-------------------|---------------
    PBKDF2    |    ✓     |      ✗      |         ✓         |     None
    bcrypt    |    ✓     |      ✗      |         ✓         |     72 bytes
    scrypt    |    ✓     |      ✓      |         ✗*        |     None
    Argon2id  |    ✓     |      ✓      |         ✓         |     None
    
    * scrypt is vulnerable to cache-timing attacks
    
    Recommendation: Use Argon2id for new applications.
    """)
    
    # What NOT to do
    print("=" * 60)
    print("NEVER DO THIS:")
    print("-" * 60)
    print("""
    ❌ SHA256(password)           - Too fast, no salt
    ❌ MD5(password)              - Too fast, broken, no salt
    ❌ SHA256(password + salt)    - Still too fast
    ❌ encrypt(password, key)     - Encryption is reversible!
    ❌ Your own scheme            - You will get it wrong
    
    ✓  Argon2id(password, salt, t, m, p)  - Best current choice
    ✓  bcrypt(password, cost)             - Good, but limited
    ✓  scrypt(password, salt, N, r, p)    - Good, complex parameters
    """)


if __name__ == "__main__":
    password_hash_demo()
