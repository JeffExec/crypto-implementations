"""
Signal Protocol Basics (Double Ratchet)
=======================================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

The Signal Protocol provides:
- End-to-end encryption
- Forward secrecy (past messages safe if key compromised)
- Break-in recovery (future messages safe after compromise)
- Deniable authentication

Used by: Signal, WhatsApp, Facebook Messenger, Google Messages

Key Components:
1. X3DH (Extended Triple Diffie-Hellman) - Initial key exchange
2. Double Ratchet - Ongoing message encryption

The "Double Ratchet" combines:
- Diffie-Hellman ratchet (provides break-in recovery)
- Symmetric ratchet (provides forward secrecy for every message)
"""

import os
import hashlib
import hmac as hmac_lib
from dataclasses import dataclass, field
from typing import Tuple, Dict, Optional
from enum import Enum


# =============================================================================
# X3DH (Extended Triple Diffie-Hellman)
# =============================================================================
"""
X3DH establishes a shared secret between two parties who may never
have communicated before, even if one is offline.

Keys involved:
- Identity Key (IK): Long-term key pair, identifies the user
- Signed Prekey (SPK): Medium-term, signed by IK, rotated periodically
- One-Time Prekey (OPK): Single-use keys for additional security

Protocol (Alice initiates to Bob):
1. Alice fetches from server: Bob's IK_B, SPK_B, OPK_B
2. Alice generates ephemeral key EK_A
3. Alice computes 4 DH values:
   DH1 = DH(IK_A, SPK_B)   # Alice's identity to Bob's signed prekey
   DH2 = DH(EK_A, IK_B)    # Alice's ephemeral to Bob's identity
   DH3 = DH(EK_A, SPK_B)   # Alice's ephemeral to Bob's signed prekey
   DH4 = DH(EK_A, OPK_B)   # Alice's ephemeral to Bob's one-time prekey
4. Shared secret SK = KDF(DH1 || DH2 || DH3 || DH4)
5. Alice sends to Bob: IK_A, EK_A, which OPK was used
6. Bob computes same DH values and derives SK
"""


def simulate_x3dh():
    """Simulate X3DH key exchange."""
    print("X3DH Key Exchange")
    print("=" * 60)
    
    # In real implementation, these would be X25519 key pairs
    # We'll simulate with random bytes
    
    # Bob's published keys (on server)
    print("\n[1] Bob publishes keys to server:")
    bob_ik_private = os.urandom(32)
    bob_ik_public = os.urandom(32)
    bob_spk_private = os.urandom(32)
    bob_spk_public = os.urandom(32)
    bob_opk_private = os.urandom(32)
    bob_opk_public = os.urandom(32)
    
    print(f"  Identity Key (IK_B):    {bob_ik_public.hex()[:16]}...")
    print(f"  Signed Prekey (SPK_B):  {bob_spk_public.hex()[:16]}...")
    print(f"  One-Time Prekey (OPK_B): {bob_opk_public.hex()[:16]}...")
    
    # Alice's keys
    print("\n[2] Alice has her keys:")
    alice_ik_private = os.urandom(32)
    alice_ik_public = os.urandom(32)
    alice_ek_private = os.urandom(32)  # Ephemeral
    alice_ek_public = os.urandom(32)
    
    print(f"  Identity Key (IK_A):    {alice_ik_public.hex()[:16]}...")
    print(f"  Ephemeral Key (EK_A):   {alice_ek_public.hex()[:16]}...")
    
    # Alice fetches Bob's keys and computes DH
    print("\n[3] Alice computes 4 DH values:")
    
    # Simulating DH with hash (real implementation uses X25519)
    dh1 = hashlib.sha256(alice_ik_private + bob_spk_public).digest()
    dh2 = hashlib.sha256(alice_ek_private + bob_ik_public).digest()
    dh3 = hashlib.sha256(alice_ek_private + bob_spk_public).digest()
    dh4 = hashlib.sha256(alice_ek_private + bob_opk_public).digest()
    
    print(f"  DH1 = DH(IK_A, SPK_B): {dh1.hex()[:16]}...")
    print(f"  DH2 = DH(EK_A, IK_B):  {dh2.hex()[:16]}...")
    print(f"  DH3 = DH(EK_A, SPK_B): {dh3.hex()[:16]}...")
    print(f"  DH4 = DH(EK_A, OPK_B): {dh4.hex()[:16]}...")
    
    # Derive shared secret
    alice_sk = hashlib.sha256(dh1 + dh2 + dh3 + dh4).digest()
    print(f"\n  Alice's shared secret: {alice_sk.hex()[:32]}...")
    
    # Alice sends initial message
    print("\n[4] Alice sends to Bob: IK_A, EK_A, OPK_B id")
    
    # Bob receives and computes same DH (with his private keys)
    print("\n[5] Bob computes same DH values:")
    dh1_bob = hashlib.sha256(bob_spk_private + alice_ik_public).digest()
    dh2_bob = hashlib.sha256(bob_ik_private + alice_ek_public).digest()
    dh3_bob = hashlib.sha256(bob_spk_private + alice_ek_public).digest()
    dh4_bob = hashlib.sha256(bob_opk_private + alice_ek_public).digest()
    
    bob_sk = hashlib.sha256(dh1_bob + dh2_bob + dh3_bob + dh4_bob).digest()
    print(f"  Bob's shared secret:   {bob_sk.hex()[:32]}...")
    
    # In real X25519, these would match
    print(f"\n  (In real X25519, these would match!)")
    
    return alice_sk  # Return for use in Double Ratchet


# =============================================================================
# Double Ratchet Algorithm
# =============================================================================

def kdf_chain(chain_key: bytes) -> Tuple[bytes, bytes]:
    """
    KDF Chain: Derives message key and next chain key.
    
    Returns (new_chain_key, message_key)
    """
    new_chain_key = hmac_lib.new(chain_key, b'\x01', hashlib.sha256).digest()
    message_key = hmac_lib.new(chain_key, b'\x02', hashlib.sha256).digest()
    return new_chain_key, message_key


def kdf_root(root_key: bytes, dh_output: bytes) -> Tuple[bytes, bytes]:
    """
    KDF Root: Derives new root key and chain key from DH output.
    
    Returns (new_root_key, new_chain_key)
    """
    # In real implementation, use HKDF
    derived = hmac_lib.new(root_key, dh_output, hashlib.sha256).digest()
    new_root_key = derived[:16] + bytes(16)
    new_chain_key = hashlib.sha256(derived).digest()
    return new_root_key, new_chain_key


@dataclass
class DoubleRatchetState:
    """
    State for the Double Ratchet algorithm.
    
    The "double" ratchet refers to:
    1. DH Ratchet: New DH exchange when receiving new public key
    2. Symmetric Ratchet: KDF chain for each message
    
    This provides:
    - Forward secrecy: Can't decrypt past messages with current keys
    - Break-in recovery: Attacker loses access after DH ratchet
    """
    # DH Ratchet
    dh_private: bytes = None
    dh_public: bytes = None
    dh_remote: bytes = None
    
    # Root key
    root_key: bytes = None
    
    # Chain keys
    sending_chain_key: bytes = None
    receiving_chain_key: bytes = None
    
    # Message counters
    sending_count: int = 0
    receiving_count: int = 0
    previous_sending_count: int = 0
    
    # Skipped message keys (for out-of-order messages)
    skipped_keys: Dict[Tuple[bytes, int], bytes] = field(default_factory=dict)


class DoubleRatchet:
    """
    Double Ratchet implementation.
    
    Each message has a header containing:
    - Sender's current DH public key
    - Message number in current chain
    - Previous chain length
    
    When receiving a new DH public key:
    1. Perform DH ratchet (compute new shared secret)
    2. Derive new sending/receiving chain keys
    """
    
    def __init__(self, initial_root_key: bytes, is_initiator: bool):
        self.state = DoubleRatchetState()
        self.state.root_key = initial_root_key
        self.is_initiator = is_initiator
        
        # Generate initial DH key pair
        self._generate_dh_keypair()
    
    def _generate_dh_keypair(self):
        """Generate new DH key pair."""
        # In real implementation, use X25519
        self.state.dh_private = os.urandom(32)
        self.state.dh_public = hashlib.sha256(self.state.dh_private).digest()
    
    def _dh(self, private: bytes, public: bytes) -> bytes:
        """Compute DH shared secret (simulated)."""
        return hashlib.sha256(private + public).digest()
    
    def init_as_bob(self, alice_dh_public: bytes):
        """Initialize as Bob (receiver of first message)."""
        self.state.dh_remote = alice_dh_public
        
        # Perform DH ratchet
        dh_output = self._dh(self.state.dh_private, self.state.dh_remote)
        self.state.root_key, self.state.receiving_chain_key = kdf_root(
            self.state.root_key, dh_output
        )
    
    def init_as_alice(self, bob_prekey_public: bytes):
        """Initialize as Alice (sender of first message)."""
        self.state.dh_remote = bob_prekey_public
        
        # Perform DH ratchet
        dh_output = self._dh(self.state.dh_private, self.state.dh_remote)
        self.state.root_key, self.state.sending_chain_key = kdf_root(
            self.state.root_key, dh_output
        )
    
    def ratchet_encrypt(self, plaintext: bytes) -> Tuple[dict, bytes]:
        """
        Encrypt a message using the Double Ratchet.
        
        Returns (header, ciphertext)
        """
        # Get message key from sending chain
        self.state.sending_chain_key, message_key = kdf_chain(
            self.state.sending_chain_key
        )
        
        # Create header
        header = {
            'dh': self.state.dh_public,
            'n': self.state.sending_count,
            'pn': self.state.previous_sending_count
        }
        
        self.state.sending_count += 1
        
        # Encrypt (simplified - real implementation uses AEAD)
        ciphertext = bytes(p ^ k for p, k in zip(
            plaintext + bytes(32 - len(plaintext) % 32),  # Pad
            message_key * ((len(plaintext) // 32) + 1)
        ))[:len(plaintext)]
        
        return header, ciphertext
    
    def ratchet_decrypt(self, header: dict, ciphertext: bytes) -> bytes:
        """
        Decrypt a message using the Double Ratchet.
        
        If header contains new DH public key, perform DH ratchet first.
        """
        # Check if we need to perform DH ratchet
        if header['dh'] != self.state.dh_remote:
            self._perform_dh_ratchet(header)
        
        # Get message key from receiving chain
        self.state.receiving_chain_key, message_key = kdf_chain(
            self.state.receiving_chain_key
        )
        
        self.state.receiving_count += 1
        
        # Decrypt
        plaintext = bytes(c ^ k for c, k in zip(
            ciphertext,
            message_key * ((len(ciphertext) // 32) + 1)
        ))[:len(ciphertext)]
        
        return plaintext
    
    def _perform_dh_ratchet(self, header: dict):
        """
        Perform DH ratchet when receiving new public key.
        
        This is the key insight: every time we see a new DH public key,
        we update our root key. This provides "break-in recovery" -
        even if an attacker compromises current keys, they lose access
        after the next DH ratchet.
        """
        self.state.previous_sending_count = self.state.sending_count
        self.state.sending_count = 0
        self.state.receiving_count = 0
        self.state.dh_remote = header['dh']
        
        # Derive receiving chain
        dh_output = self._dh(self.state.dh_private, self.state.dh_remote)
        self.state.root_key, self.state.receiving_chain_key = kdf_root(
            self.state.root_key, dh_output
        )
        
        # Generate new DH key pair
        self._generate_dh_keypair()
        
        # Derive sending chain
        dh_output = self._dh(self.state.dh_private, self.state.dh_remote)
        self.state.root_key, self.state.sending_chain_key = kdf_root(
            self.state.root_key, dh_output
        )


def demo_double_ratchet():
    """Demonstrate the Double Ratchet algorithm."""
    print("\n" + "=" * 60)
    print("Double Ratchet Demonstration")
    print("=" * 60)
    
    # Shared secret from X3DH
    shared_secret = os.urandom(32)
    print(f"\nInitial shared secret (from X3DH): {shared_secret.hex()[:32]}...")
    
    # Initialize ratchets
    alice = DoubleRatchet(shared_secret, is_initiator=True)
    bob = DoubleRatchet(shared_secret, is_initiator=False)
    
    # Alice initializes with Bob's prekey
    print("\n[Setup]")
    print(f"  Alice's DH public: {alice.state.dh_public.hex()[:16]}...")
    print(f"  Bob's DH public:   {bob.state.dh_public.hex()[:16]}...")
    
    # Initialize the ratchets
    alice.init_as_alice(bob.state.dh_public)
    bob.init_as_bob(alice.state.dh_public)
    
    # Alice sends messages
    print("\n[Messages Alice → Bob]")
    for i, msg in enumerate([b"Hello Bob!", b"How are you?", b"Nice weather!"]):
        header, ciphertext = alice.ratchet_encrypt(msg)
        print(f"\n  Message {i+1}: '{msg.decode()}'")
        print(f"    Ciphertext: {ciphertext.hex()[:24]}...")
        print(f"    DH Key:     {header['dh'].hex()[:16]}...")
        print(f"    Msg #:      {header['n']}")
        
        # Bob decrypts
        decrypted = bob.ratchet_decrypt(header, ciphertext)
        print(f"    Decrypted:  '{decrypted.decode()}'")
    
    # Bob replies (this triggers DH ratchet!)
    print("\n[Messages Bob → Alice (DH Ratchet Triggered!)]")
    for i, msg in enumerate([b"Hi Alice!", b"I'm great!"]):
        header, ciphertext = bob.ratchet_encrypt(msg)
        print(f"\n  Message {i+1}: '{msg.decode()}'")
        print(f"    Ciphertext: {ciphertext.hex()[:24]}...")
        print(f"    NEW DH Key: {header['dh'].hex()[:16]}...")
        print(f"    Msg #:      {header['n']}")
        
        decrypted = alice.ratchet_decrypt(header, ciphertext)
        print(f"    Decrypted:  '{decrypted.decode()}'")
    
    print("\n" + "-" * 60)
    print("Security Properties Demonstrated:")
    print("""
    1. Forward Secrecy: Each message uses a derived key that's 
       immediately discarded. Even if current state is compromised,
       past messages can't be decrypted.
    
    2. Break-in Recovery: When Bob sent a message with a new DH key,
       both sides performed a DH ratchet. An attacker who compromised
       Alice's state before this point loses access after the ratchet.
    
    3. The symmetric ratchet (KDF chain) advances with every message,
       while the DH ratchet advances when the direction changes.
    """)


def demo():
    """Full Signal Protocol demonstration."""
    print("Signal Protocol Overview")
    print("=" * 60)
    
    print("""
    The Signal Protocol provides secure messaging with:
    
    1. Asynchronous Key Exchange (X3DH):
       - Alice can send to Bob even if Bob is offline
       - Server stores Bob's prekeys
       - No real-time interaction needed
    
    2. Perfect Forward Secrecy:
       - Compromise of long-term keys doesn't reveal past messages
       - Each message uses unique key material
    
    3. Break-in Recovery:
       - If an attacker compromises current state, they lose access
         after the next DH ratchet (when conversation direction changes)
    
    4. Deniable Authentication:
       - Anyone could have created the messages
       - No cryptographic proof of who sent what
       - Unlike signatures which provide non-repudiation
    
    Protocol Flow:
    
    Alice                                              Bob
    ------                                             ----
    [1] Request Bob's prekeys (IK, SPK, OPK)   →    [Server]
        ← [Server responds with Bob's keys]
    
    [2] X3DH key agreement (4 DH operations)
        Compute shared secret SK
    
    [3] Initialize Double Ratchet with SK
        Generate ephemeral DH key
    
    [4] Send first message:                    →       Bob
        - Alice's identity key
        - Ephemeral DH key
        - Encrypted message
    
    [5]                                                Bob performs X3DH
                                                       Derives same SK
                                                       Initializes ratchet
                                                       Decrypts message
    
    [6] Ongoing: Double Ratchet for all future messages
    """)
    
    # Run X3DH simulation
    simulate_x3dh()
    
    # Run Double Ratchet demonstration
    demo_double_ratchet()


if __name__ == "__main__":
    demo()
