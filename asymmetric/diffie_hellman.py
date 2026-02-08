"""
Diffie-Hellman Key Exchange Implementation
==========================================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

Diffie-Hellman allows two parties to establish a shared secret
over an insecure channel, without any prior shared secrets.

This is the foundation of modern key exchange, used in:
- TLS/SSL
- SSH
- IPsec
- Signal Protocol

The math:
1. Public parameters: prime p, generator g
2. Alice picks private a, computes A = g^a mod p
3. Bob picks private b, computes B = g^b mod p
4. They exchange A and B publicly
5. Alice computes s = B^a mod p = g^(ab) mod p
6. Bob computes s = A^b mod p = g^(ab) mod p
7. Both have the same shared secret s!

Security relies on the Discrete Logarithm Problem (DLP):
Given g, p, and g^x mod p, it's computationally hard to find x.
"""

import random
import hashlib
from typing import Tuple


# Well-known safe prime from RFC 3526 (MODP Group 14, 2048-bit)
# In practice, use these standardized parameters
MODP_2048_P = int("""
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
""".replace(' ', '').replace('\n', ''), 16)

MODP_2048_G = 2

# Small prime for demonstration (NOT SECURE!)
DEMO_P = 23
DEMO_G = 5


def generate_private_key(p: int) -> int:
    """Generate a random private key in range [2, p-2]."""
    return random.randint(2, p - 2)


def generate_public_key(private_key: int, g: int, p: int) -> int:
    """
    Generate public key: A = g^a mod p
    
    This uses Python's built-in modular exponentiation,
    which implements fast exponentiation (square-and-multiply).
    """
    return pow(g, private_key, p)


def compute_shared_secret(their_public: int, my_private: int, p: int) -> int:
    """
    Compute shared secret: s = B^a mod p (or A^b mod p)
    
    Both parties compute the same value:
    Alice: s = B^a = (g^b)^a = g^(ab) mod p
    Bob:   s = A^b = (g^a)^b = g^(ab) mod p
    """
    return pow(their_public, my_private, p)


def derive_key(shared_secret: int, key_length: int = 32) -> bytes:
    """
    Derive a symmetric key from the shared secret using HKDF-like approach.
    
    The raw DH shared secret should never be used directly as a key!
    Always use a KDF (Key Derivation Function) like HKDF.
    """
    secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, 'big')
    
    # Simple KDF (in practice, use HKDF from a crypto library)
    return hashlib.sha256(secret_bytes).digest()[:key_length]


class DHParty:
    """Represents one party in a DH key exchange."""
    
    def __init__(self, p: int = MODP_2048_P, g: int = MODP_2048_G, name: str = "Party"):
        self.p = p
        self.g = g
        self.name = name
        self.private_key = generate_private_key(p)
        self.public_key = generate_public_key(self.private_key, g, p)
        self.shared_secret = None
        self.symmetric_key = None
    
    def receive_public_key(self, their_public: int) -> None:
        """Receive the other party's public key and compute shared secret."""
        self.shared_secret = compute_shared_secret(their_public, self.private_key, self.p)
        self.symmetric_key = derive_key(self.shared_secret)
    
    def __repr__(self):
        return f"{self.name}(public={self.public_key})"


# =============================================================================
# Man-in-the-Middle Attack Demonstration
# =============================================================================
"""
Basic DH is vulnerable to Man-in-the-Middle (MITM) attacks!

Without authentication, an attacker Mallory can:
1. Intercept Alice's public key A
2. Send her own public key M1 to Bob (pretending to be Alice)
3. Intercept Bob's public key B  
4. Send her own public key M2 to Alice (pretending to be Bob)

Now:
- Alice thinks she's talking to Bob, but shares a key with Mallory
- Bob thinks he's talking to Alice, but shares a key with Mallory
- Mallory can decrypt, read, modify, and re-encrypt all messages!

Solution: Authenticated DH (e.g., signed DH keys, or use protocols like TLS)
"""


def demonstrate_mitm_attack():
    """Demonstrate how MITM attack works on unauthenticated DH."""
    print("\n" + "=" * 60)
    print("Man-in-the-Middle Attack Demonstration")
    print("=" * 60)
    
    p, g = DEMO_P, DEMO_G
    
    # Legitimate parties
    alice = DHParty(p, g, "Alice")
    bob = DHParty(p, g, "Bob")
    
    # Attacker
    mallory = DHParty(p, g, "Mallory")
    mallory_for_bob = DHParty(p, g, "Mallory-as-Alice")
    
    print(f"\nAlice's public key: {alice.public_key}")
    print(f"Bob's public key: {bob.public_key}")
    print(f"Mallory's public keys: {mallory.public_key}, {mallory_for_bob.public_key}")
    
    # Normal exchange (what should happen)
    print("\n--- Normal Exchange (without MITM) ---")
    alice_normal = DHParty(p, g, "Alice-Normal")
    bob_normal = DHParty(p, g, "Bob-Normal")
    alice_normal.receive_public_key(bob_normal.public_key)
    bob_normal.receive_public_key(alice_normal.public_key)
    print(f"Alice's shared secret: {alice_normal.shared_secret}")
    print(f"Bob's shared secret: {bob_normal.shared_secret}")
    print(f"Secrets match: {alice_normal.shared_secret == bob_normal.shared_secret}")
    
    # MITM attack
    print("\n--- With MITM Attack ---")
    
    # Mallory intercepts and substitutes
    # Alice receives Mallory's key instead of Bob's
    alice.receive_public_key(mallory.public_key)
    mallory.receive_public_key(alice.public_key)
    
    # Bob receives Mallory's key instead of Alice's
    bob.receive_public_key(mallory_for_bob.public_key)
    mallory_for_bob.receive_public_key(bob.public_key)
    
    print(f"Alice thinks shared secret is: {alice.shared_secret}")
    print(f"Mallory-Alice shared secret: {mallory.shared_secret}")
    print(f"Match: {alice.shared_secret == mallory.shared_secret}")
    
    print(f"\nBob thinks shared secret is: {bob.shared_secret}")
    print(f"Mallory-Bob shared secret: {mallory_for_bob.shared_secret}")
    print(f"Match: {bob.shared_secret == mallory_for_bob.shared_secret}")
    
    print(f"\nAlice-Bob direct match: {alice.shared_secret == bob.shared_secret}")
    print("\nMallory can now decrypt and re-encrypt all messages!")


# =============================================================================
# Ephemeral Diffie-Hellman (DHE / ECDHE)
# =============================================================================
"""
Forward Secrecy with Ephemeral DH
================================

Problem: If long-term private key is compromised, all past sessions 
are compromised.

Solution: Use ephemeral (temporary) DH keys for each session.

- Static DH: Same private key for many sessions
- Ephemeral DH (DHE): New private key for each session

Benefits:
- Forward secrecy: Compromising long-term key doesn't affect past sessions
- Key compromise impersonation protection

TLS 1.3 requires ephemeral key exchange (no static DH allowed).
"""


def ephemeral_key_exchange(p: int, g: int) -> Tuple[bytes, bytes]:
    """
    Simulate ephemeral DH key exchange.
    
    Returns symmetric keys for both parties.
    """
    # Both parties generate fresh keys for this session
    alice = DHParty(p, g, "Alice")
    bob = DHParty(p, g, "Bob")
    
    # Exchange public keys
    alice.receive_public_key(bob.public_key)
    bob.receive_public_key(alice.public_key)
    
    return alice.symmetric_key, bob.symmetric_key


def demo():
    """Demonstrate Diffie-Hellman key exchange."""
    print("Diffie-Hellman Key Exchange Demonstration")
    print("=" * 60)
    
    # Use small parameters for visible output
    p, g = DEMO_P, DEMO_G
    
    print(f"\nPublic parameters:")
    print(f"  Prime p = {p}")
    print(f"  Generator g = {g}")
    
    # Alice generates her keys
    alice_private = generate_private_key(p)
    alice_public = generate_public_key(alice_private, g, p)
    
    print(f"\nAlice:")
    print(f"  Private key a = {alice_private}")
    print(f"  Public key A = g^a mod p = {g}^{alice_private} mod {p} = {alice_public}")
    
    # Bob generates his keys
    bob_private = generate_private_key(p)
    bob_public = generate_public_key(bob_private, g, p)
    
    print(f"\nBob:")
    print(f"  Private key b = {bob_private}")
    print(f"  Public key B = g^b mod p = {g}^{bob_private} mod {p} = {bob_public}")
    
    # They exchange public keys and compute shared secret
    alice_shared = compute_shared_secret(bob_public, alice_private, p)
    bob_shared = compute_shared_secret(alice_public, bob_private, p)
    
    print(f"\nShared secret computation:")
    print(f"  Alice: s = B^a mod p = {bob_public}^{alice_private} mod {p} = {alice_shared}")
    print(f"  Bob:   s = A^b mod p = {alice_public}^{bob_private} mod {p} = {bob_shared}")
    print(f"  Secrets match: {alice_shared == bob_shared}")
    
    # Derive symmetric key
    alice_key = derive_key(alice_shared)
    bob_key = derive_key(bob_shared)
    
    print(f"\nDerived symmetric keys:")
    print(f"  Alice: {alice_key.hex()}")
    print(f"  Bob:   {bob_key.hex()}")
    print(f"  Keys match: {alice_key == bob_key}")
    
    # MITM demonstration
    demonstrate_mitm_attack()
    
    # Ephemeral DH
    print("\n" + "=" * 60)
    print("Ephemeral DH (Forward Secrecy)")
    print("=" * 60)
    
    print("\nSession 1:")
    key1_a, key1_b = ephemeral_key_exchange(p, g)
    print(f"  Symmetric key: {key1_a.hex()}")
    
    print("\nSession 2:")
    key2_a, key2_b = ephemeral_key_exchange(p, g)
    print(f"  Symmetric key: {key2_a.hex()}")
    
    print(f"\nDifferent keys for each session: {key1_a != key2_a}")
    print("Even if one session key is compromised, others are safe!")


if __name__ == "__main__":
    demo()
