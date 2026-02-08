"""
TLS 1.3 Handshake Walkthrough
=============================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

TLS 1.3 is a major improvement over TLS 1.2:
- Faster: 1-RTT (round-trip time) handshake, 0-RTT resumption
- Simpler: Removed legacy algorithms, simplified cipher suites
- More secure: Forward secrecy required, no RSA key exchange

Handshake Overview (1-RTT):
===========================

Client                                          Server
------                                          ------
ClientHello          ───────────────────────►
  + key_share
  + signature_algorithms
  + supported_versions

                     ◄───────────────────────   ServerHello
                                                  + key_share
                                                {EncryptedExtensions}
                                                {CertificateRequest*}
                                                {Certificate}
                                                {CertificateVerify}
                                                {Finished}

{Certificate*}       ───────────────────────►
{CertificateVerify*}
{Finished}           ───────────────────────►

[Application Data]   ◄─────────────────────►   [Application Data]


{} = encrypted with handshake keys
[] = encrypted with application keys
*  = optional
"""

import os
import hashlib
import hmac as hmac_lib
from dataclasses import dataclass
from typing import List, Tuple, Optional
from enum import Enum


class CipherSuite(Enum):
    """TLS 1.3 Cipher Suites (AEAD only)."""
    TLS_AES_128_GCM_SHA256 = 0x1301
    TLS_AES_256_GCM_SHA384 = 0x1302
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303


class SignatureScheme(Enum):
    """Signature algorithms for certificate verification."""
    RSA_PKCS1_SHA256 = 0x0401
    RSA_PSS_SHA256 = 0x0804
    ECDSA_SECP256R1_SHA256 = 0x0403
    ED25519 = 0x0807


class NamedGroup(Enum):
    """Supported groups for key exchange."""
    SECP256R1 = 0x0017
    SECP384R1 = 0x0018
    X25519 = 0x001D
    X448 = 0x001E


@dataclass
class KeyShareEntry:
    """A key share for ECDH."""
    group: NamedGroup
    key_exchange: bytes  # Public key


@dataclass
class ClientHello:
    """
    ClientHello message - starts the handshake.
    
    New in TLS 1.3:
    - key_share extension (for ECDH)
    - supported_versions extension (must include 0x0304 = TLS 1.3)
    - No session ID (use PSK for resumption instead)
    """
    random: bytes  # 32 bytes of random
    cipher_suites: List[CipherSuite]
    signature_algorithms: List[SignatureScheme]
    supported_groups: List[NamedGroup]
    key_shares: List[KeyShareEntry]


@dataclass
class ServerHello:
    """
    ServerHello message - server's response with selected parameters.
    
    Server selects:
    - Cipher suite (must be from client's list)
    - Key share (one group from client's key_shares)
    """
    random: bytes  # 32 bytes of random
    cipher_suite: CipherSuite
    key_share: KeyShareEntry


# =============================================================================
# HKDF (HMAC-based Key Derivation Function)
# =============================================================================

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """
    HKDF-Extract: Extract a fixed-length PRK from input keying material.
    
    PRK = HMAC-Hash(salt, IKM)
    """
    if not salt:
        salt = bytes(32)  # Hash length zeros
    return hmac_lib.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """
    HKDF-Expand: Expand PRK to desired length using info.
    
    T(0) = empty string
    T(1) = HMAC-Hash(PRK, T(0) | info | 0x01)
    T(2) = HMAC-Hash(PRK, T(1) | info | 0x02)
    ...
    """
    hash_len = 32  # SHA-256
    n = (length + hash_len - 1) // hash_len
    
    okm = b''
    t = b''
    
    for i in range(1, n + 1):
        t = hmac_lib.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    
    return okm[:length]


def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    """
    HKDF-Expand-Label as used in TLS 1.3.
    
    HkdfLabel = length || "tls13 " || label || context
    """
    label_bytes = b'tls13 ' + label.encode()
    
    # Build HkdfLabel structure
    hkdf_label = (
        length.to_bytes(2, 'big') +
        bytes([len(label_bytes)]) + label_bytes +
        bytes([len(context)]) + context
    )
    
    return hkdf_expand(secret, hkdf_label, length)


def derive_secret(secret: bytes, label: str, messages_hash: bytes) -> bytes:
    """
    Derive-Secret as used in TLS 1.3.
    
    Derive-Secret(Secret, Label, Messages) =
        HKDF-Expand-Label(Secret, Label, Hash(Messages), Hash.length)
    """
    return hkdf_expand_label(secret, label, messages_hash, 32)


# =============================================================================
# TLS 1.3 Key Schedule
# =============================================================================

class TLS13KeySchedule:
    """
    TLS 1.3 Key Schedule.
    
    The key schedule derives all secrets from:
    1. PSK (pre-shared key, or zeros)
    2. ECDH shared secret
    
    Key derivation tree:
    
                 0 (PSK or 0)
                    |
                    v
         HKDF-Extract = Early Secret
                    |
                    v
              Derive-Secret(., "derived", "")
                    |
                    v
         HKDF-Extract = Handshake Secret
              (with ECDH shared secret)
                    |
                    +-----> client_handshake_traffic_secret
                    +-----> server_handshake_traffic_secret
                    |
                    v
              Derive-Secret(., "derived", "")
                    |
                    v
         HKDF-Extract = Master Secret
                    |
                    +-----> client_application_traffic_secret
                    +-----> server_application_traffic_secret
    """
    
    def __init__(self):
        self.early_secret = None
        self.handshake_secret = None
        self.master_secret = None
        self.transcript_hash = hashlib.sha256()
    
    def update_transcript(self, message: bytes):
        """Add message to transcript hash."""
        self.transcript_hash.update(message)
    
    def get_transcript_hash(self) -> bytes:
        """Get current transcript hash (without finalizing)."""
        return self.transcript_hash.copy().digest()
    
    def derive_early_secret(self, psk: bytes = None):
        """Derive early secret (from PSK or zeros)."""
        if psk is None:
            psk = bytes(32)  # No PSK = zeros
        
        self.early_secret = hkdf_extract(bytes(32), psk)
        return self.early_secret
    
    def derive_handshake_secret(self, shared_secret: bytes):
        """Derive handshake secret after ECDH."""
        if self.early_secret is None:
            self.derive_early_secret()
        
        # Derive intermediate secret
        derived = derive_secret(self.early_secret, "derived", bytes(32))
        
        # Extract handshake secret with shared secret
        self.handshake_secret = hkdf_extract(derived, shared_secret)
        return self.handshake_secret
    
    def derive_handshake_traffic_secrets(self):
        """Derive client and server handshake traffic secrets."""
        transcript = self.get_transcript_hash()
        
        client_secret = derive_secret(
            self.handshake_secret, 
            "c hs traffic", 
            transcript
        )
        server_secret = derive_secret(
            self.handshake_secret,
            "s hs traffic",
            transcript
        )
        
        return client_secret, server_secret
    
    def derive_master_secret(self):
        """Derive master secret."""
        derived = derive_secret(self.handshake_secret, "derived", bytes(32))
        self.master_secret = hkdf_extract(derived, bytes(32))
        return self.master_secret
    
    def derive_application_traffic_secrets(self):
        """Derive client and server application traffic secrets."""
        if self.master_secret is None:
            self.derive_master_secret()
        
        transcript = self.get_transcript_hash()
        
        client_secret = derive_secret(
            self.master_secret,
            "c ap traffic",
            transcript
        )
        server_secret = derive_secret(
            self.master_secret,
            "s ap traffic",
            transcript
        )
        
        return client_secret, server_secret
    
    def derive_traffic_keys(self, secret: bytes, key_len: int = 16, iv_len: int = 12):
        """Derive actual encryption keys from traffic secret."""
        key = hkdf_expand_label(secret, "key", b"", key_len)
        iv = hkdf_expand_label(secret, "iv", b"", iv_len)
        return key, iv


# =============================================================================
# Simulated Handshake
# =============================================================================

def simulate_handshake():
    """Simulate a TLS 1.3 handshake."""
    print("\n" + "=" * 70)
    print("TLS 1.3 Handshake Simulation")
    print("=" * 70)
    
    # Initialize key schedule
    client_ks = TLS13KeySchedule()
    server_ks = TLS13KeySchedule()
    
    # ==== ClientHello ====
    print("\n[1] Client → Server: ClientHello")
    print("-" * 50)
    
    client_random = os.urandom(32)
    
    # In real TLS, client generates ECDH keypair
    # Simulating with random bytes
    client_private_key = os.urandom(32)
    client_public_key = os.urandom(32)  # Would be derived from private key
    
    client_hello = ClientHello(
        random=client_random,
        cipher_suites=[
            CipherSuite.TLS_AES_128_GCM_SHA256,
            CipherSuite.TLS_CHACHA20_POLY1305_SHA256
        ],
        signature_algorithms=[
            SignatureScheme.ECDSA_SECP256R1_SHA256,
            SignatureScheme.RSA_PSS_SHA256
        ],
        supported_groups=[NamedGroup.X25519, NamedGroup.SECP256R1],
        key_shares=[KeyShareEntry(NamedGroup.X25519, client_public_key)]
    )
    
    print(f"  Random: {client_random.hex()[:32]}...")
    print(f"  Cipher Suites: {[cs.name for cs in client_hello.cipher_suites]}")
    print(f"  Key Share Group: {client_hello.key_shares[0].group.name}")
    
    # Update transcript
    client_hello_bytes = client_random + client_public_key  # Simplified
    client_ks.update_transcript(client_hello_bytes)
    server_ks.update_transcript(client_hello_bytes)
    
    # ==== ServerHello ====
    print("\n[2] Server → Client: ServerHello")
    print("-" * 50)
    
    server_random = os.urandom(32)
    server_private_key = os.urandom(32)
    server_public_key = os.urandom(32)
    
    server_hello = ServerHello(
        random=server_random,
        cipher_suite=CipherSuite.TLS_AES_128_GCM_SHA256,
        key_share=KeyShareEntry(NamedGroup.X25519, server_public_key)
    )
    
    print(f"  Random: {server_random.hex()[:32]}...")
    print(f"  Selected Cipher: {server_hello.cipher_suite.name}")
    print(f"  Server Key Share: {server_public_key.hex()[:32]}...")
    
    # Update transcript
    server_hello_bytes = server_random + server_public_key
    client_ks.update_transcript(server_hello_bytes)
    server_ks.update_transcript(server_hello_bytes)
    
    # ==== ECDH Shared Secret ====
    print("\n[3] Both sides compute ECDH shared secret")
    print("-" * 50)
    
    # In real TLS, this would be:
    # shared_secret = X25519(my_private, their_public)
    # For simulation, we'll use a fixed value
    shared_secret = hashlib.sha256(
        client_private_key + server_public_key
    ).digest()
    
    print(f"  Shared Secret: {shared_secret.hex()[:32]}...")
    
    # ==== Key Schedule ====
    print("\n[4] Derive Handshake Keys")
    print("-" * 50)
    
    client_ks.derive_early_secret()
    client_ks.derive_handshake_secret(shared_secret)
    
    server_ks.derive_early_secret()
    server_ks.derive_handshake_secret(shared_secret)
    
    c_hs_secret, s_hs_secret = client_ks.derive_handshake_traffic_secrets()
    
    print(f"  Client HS Traffic Secret: {c_hs_secret.hex()[:32]}...")
    print(f"  Server HS Traffic Secret: {s_hs_secret.hex()[:32]}...")
    
    # Derive actual keys
    c_key, c_iv = client_ks.derive_traffic_keys(c_hs_secret)
    s_key, s_iv = server_ks.derive_traffic_keys(s_hs_secret)
    
    print(f"  Client HS Key: {c_key.hex()}")
    print(f"  Client HS IV:  {c_iv.hex()}")
    
    # ==== Server Encrypted Messages ====
    print("\n[5] Server → Client: EncryptedExtensions, Certificate, Finished")
    print("-" * 50)
    print("  (Encrypted with server handshake key)")
    print("  Contains:")
    print("    - EncryptedExtensions (ALPN, etc.)")
    print("    - Certificate (server's X.509 cert)")
    print("    - CertificateVerify (signature over transcript)")
    print("    - Finished (MAC over transcript)")
    
    # Update transcript with server messages (simplified)
    server_encrypted_messages = os.urandom(256)  # Placeholder
    client_ks.update_transcript(server_encrypted_messages)
    server_ks.update_transcript(server_encrypted_messages)
    
    # ==== Client Finished ====
    print("\n[6] Client → Server: Finished")
    print("-" * 50)
    print("  (Encrypted with client handshake key)")
    
    # Finished contains verify_data = HMAC(finished_key, transcript_hash)
    finished_key = hkdf_expand_label(c_hs_secret, "finished", b"", 32)
    verify_data = hmac_lib.new(
        finished_key, 
        client_ks.get_transcript_hash(), 
        hashlib.sha256
    ).digest()
    
    print(f"  Verify Data: {verify_data.hex()[:32]}...")
    
    # Update transcript
    client_ks.update_transcript(verify_data)
    server_ks.update_transcript(verify_data)
    
    # ==== Application Keys ====
    print("\n[7] Derive Application Keys")
    print("-" * 50)
    
    client_ks.derive_master_secret()
    c_app_secret, s_app_secret = client_ks.derive_application_traffic_secrets()
    
    c_app_key, c_app_iv = client_ks.derive_traffic_keys(c_app_secret)
    s_app_key, s_app_iv = server_ks.derive_traffic_keys(s_app_secret)
    
    print(f"  Client App Traffic Secret: {c_app_secret.hex()[:32]}...")
    print(f"  Server App Traffic Secret: {s_app_secret.hex()[:32]}...")
    print(f"  Client App Key: {c_app_key.hex()}")
    print(f"  Server App Key: {s_app_key.hex()}")
    
    print("\n[8] Handshake Complete!")
    print("-" * 50)
    print("  Both sides now have symmetric keys for application data.")
    print("  All communication from this point is encrypted with AEAD.")
    
    return c_app_key, s_app_key


def demo():
    """Demonstrate TLS 1.3 concepts."""
    print("TLS 1.3 Protocol Overview")
    print("=" * 70)
    
    print("""
    Key Improvements in TLS 1.3:
    
    1. Faster Handshake (1-RTT):
       - Client sends key share in first message
       - Server can respond with encrypted data immediately
       - Optional 0-RTT for resumption (but has replay risks!)
    
    2. Forward Secrecy Required:
       - No RSA key exchange (was vulnerable if server key leaked)
       - Only ephemeral ECDH allowed
       - Past sessions safe even if long-term key compromised
    
    3. Simplified Cipher Suites:
       - Only AEAD ciphers (AES-GCM, ChaCha20-Poly1305)
       - No more CBC mode or separate MAC
       - Hash algorithm tied to HKDF, not cipher
    
    4. Removed Insecure Features:
       - No RSA key exchange
       - No RC4, 3DES, MD5, SHA-1
       - No compression (CRIME attack)
       - No renegotiation
    
    5. Encrypted Handshake:
       - Certificate encrypted (privacy)
       - Server identity hidden from passive observers
    """)
    
    # Run simulation
    simulate_handshake()


if __name__ == "__main__":
    demo()
