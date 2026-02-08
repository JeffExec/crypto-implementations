"""
Elliptic Curve Cryptography (ECC) Implementation
================================================
FOR LEARNING ONLY - NOT FOR PRODUCTION USE

Elliptic curves provide the same security as RSA with much smaller keys:
- 256-bit ECC ≈ 3072-bit RSA
- Faster operations
- Smaller signatures and keys

The curve: y² = x³ + ax + b (mod p)

Key operations:
- Point Addition: P + Q = R
- Point Doubling: P + P = 2P
- Scalar Multiplication: nP = P + P + ... + P (n times)

Security relies on the Elliptic Curve Discrete Logarithm Problem (ECDLP):
Given points G and Q = nG, it's hard to find n.

Common curves:
- secp256k1 (Bitcoin)
- P-256 (NIST, TLS)
- Curve25519 (modern protocols)
"""

from typing import Optional, Tuple


class Point:
    """A point on an elliptic curve, or the point at infinity."""
    
    def __init__(self, x: Optional[int], y: Optional[int], curve: 'EllipticCurve'):
        self.x = x
        self.y = y
        self.curve = curve
    
    def is_infinity(self) -> bool:
        """The point at infinity (identity element)."""
        return self.x is None and self.y is None
    
    def __eq__(self, other):
        if not isinstance(other, Point):
            return False
        return self.x == other.x and self.y == other.y and self.curve == other.curve
    
    def __repr__(self):
        if self.is_infinity():
            return "Point(∞)"
        return f"Point({self.x}, {self.y})"
    
    def __neg__(self):
        """Negation: -P = (x, -y)"""
        if self.is_infinity():
            return self
        return Point(self.x, (-self.y) % self.curve.p, self.curve)
    
    def __add__(self, other: 'Point') -> 'Point':
        """Point addition using the curve's add method."""
        return self.curve.add(self, other)
    
    def __rmul__(self, scalar: int) -> 'Point':
        """Scalar multiplication: n * P"""
        return self.curve.multiply(self, scalar)


class EllipticCurve:
    """
    An elliptic curve over a prime field: y² = x³ + ax + b (mod p)
    
    The curve must satisfy 4a³ + 27b² ≠ 0 (mod p) to be non-singular.
    """
    
    def __init__(self, a: int, b: int, p: int, G: Tuple[int, int], n: int, name: str = ""):
        """
        Initialize elliptic curve.
        
        Args:
            a, b: Curve parameters
            p: Prime field modulus
            G: Generator point (base point)
            n: Order of the generator (smallest n where nG = ∞)
            name: Curve name for display
        """
        self.a = a
        self.b = b
        self.p = p
        self.n = n  # Order of generator
        self.name = name
        
        # Generator point
        self.G = Point(G[0], G[1], self)
        
        # Verify curve is non-singular
        discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
        if discriminant == 0:
            raise ValueError("Singular curve (discriminant = 0)")
    
    def infinity(self) -> Point:
        """Return the point at infinity (identity element)."""
        return Point(None, None, self)
    
    def is_on_curve(self, point: Point) -> bool:
        """Check if a point is on the curve."""
        if point.is_infinity():
            return True
        
        # Check: y² = x³ + ax + b (mod p)
        left = pow(point.y, 2, self.p)
        right = (pow(point.x, 3, self.p) + self.a * point.x + self.b) % self.p
        return left == right
    
    def mod_inverse(self, a: int) -> int:
        """Compute modular inverse using extended Euclidean algorithm."""
        if a == 0:
            raise ValueError("Cannot invert 0")
        
        # Using Fermat's little theorem: a^(-1) = a^(p-2) mod p
        return pow(a, self.p - 2, self.p)
    
    def add(self, P: Point, Q: Point) -> Point:
        """
        Add two points on the curve.
        
        Three cases:
        1. P or Q is infinity → return the other
        2. P = -Q → return infinity
        3. Otherwise → compute using formulas
        
        For P + Q where P ≠ Q:
            λ = (y₂ - y₁) / (x₂ - x₁)
            x₃ = λ² - x₁ - x₂
            y₃ = λ(x₁ - x₃) - y₁
        
        For P + P (doubling):
            λ = (3x₁² + a) / (2y₁)
            x₃ = λ² - 2x₁
            y₃ = λ(x₁ - x₃) - y₁
        """
        # Handle infinity
        if P.is_infinity():
            return Q
        if Q.is_infinity():
            return P
        
        # Handle P = -Q
        if P.x == Q.x and P.y == (-Q.y) % self.p:
            return self.infinity()
        
        # Compute lambda (slope)
        if P == Q:
            # Point doubling
            # λ = (3x² + a) / (2y)
            num = (3 * pow(P.x, 2, self.p) + self.a) % self.p
            den = (2 * P.y) % self.p
        else:
            # Point addition
            # λ = (y₂ - y₁) / (x₂ - x₁)
            num = (Q.y - P.y) % self.p
            den = (Q.x - P.x) % self.p
        
        # λ = num * den^(-1) mod p
        lam = (num * self.mod_inverse(den)) % self.p
        
        # Compute result point
        x3 = (pow(lam, 2, self.p) - P.x - Q.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        
        return Point(x3, y3, self)
    
    def multiply(self, P: Point, n: int) -> Point:
        """
        Scalar multiplication using double-and-add algorithm.
        
        Computes nP = P + P + ... + P (n times)
        
        This is the EC equivalent of modular exponentiation.
        
        WARNING: This naive implementation is vulnerable to timing attacks!
        Use Montgomery ladder or constant-time implementation in practice.
        """
        if n < 0:
            return self.multiply(-P, -n)
        if n == 0:
            return self.infinity()
        
        result = self.infinity()
        addend = P
        
        # Double-and-add
        while n:
            if n & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)  # Double
            n >>= 1
        
        return result
    
    def __eq__(self, other):
        if not isinstance(other, EllipticCurve):
            return False
        return self.a == other.a and self.b == other.b and self.p == other.p


# =============================================================================
# Standard Curves
# =============================================================================

# secp256k1 (Bitcoin's curve)
# y² = x³ + 7 (mod p)
SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
SECP256K1_A = 0
SECP256K1_B = 7
SECP256K1_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
SECP256K1_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8
SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

# Small curve for demonstration
# y² = x³ + 2x + 3 (mod 97)
DEMO_CURVE = EllipticCurve(
    a=2, b=3, p=97,
    G=(3, 6),  # Generator point
    n=5,       # Order (5G = ∞)
    name="Demo Curve"
)


def create_secp256k1() -> EllipticCurve:
    """Create the secp256k1 curve (Bitcoin's curve)."""
    return EllipticCurve(
        a=SECP256K1_A,
        b=SECP256K1_B,
        p=SECP256K1_P,
        G=(SECP256K1_GX, SECP256K1_GY),
        n=SECP256K1_N,
        name="secp256k1"
    )


# =============================================================================
# ECDH (Elliptic Curve Diffie-Hellman)
# =============================================================================

class ECDH:
    """
    Elliptic Curve Diffie-Hellman key exchange.
    
    Same concept as regular DH, but using EC scalar multiplication:
    - Alice: private key a, public key A = aG
    - Bob: private key b, public key B = bG
    - Shared secret: aB = a(bG) = abG = b(aG) = bA
    """
    
    def __init__(self, curve: EllipticCurve):
        self.curve = curve
        self.private_key = None
        self.public_key = None
    
    def generate_keypair(self, private_key: int = None) -> Tuple[int, Point]:
        """Generate ECDH keypair."""
        import random
        
        if private_key is None:
            # Random private key in [1, n-1]
            private_key = random.randint(1, self.curve.n - 1)
        
        self.private_key = private_key
        self.public_key = private_key * self.curve.G
        
        return self.private_key, self.public_key
    
    def compute_shared_secret(self, their_public_key: Point) -> Point:
        """Compute shared secret from other party's public key."""
        return self.private_key * their_public_key


# =============================================================================
# ECDSA (Elliptic Curve Digital Signature Algorithm)
# =============================================================================

class ECDSA:
    """
    Elliptic Curve Digital Signature Algorithm.
    
    Used in Bitcoin, TLS, and many other applications.
    
    Signing (message m, private key d):
    1. k = random in [1, n-1]
    2. (x, y) = kG
    3. r = x mod n
    4. s = k^(-1) * (hash(m) + r*d) mod n
    5. Signature = (r, s)
    
    Verification (message m, public key Q, signature (r, s)):
    1. w = s^(-1) mod n
    2. u1 = hash(m) * w mod n
    3. u2 = r * w mod n
    4. (x, y) = u1*G + u2*Q
    5. Valid if r == x mod n
    """
    
    def __init__(self, curve: EllipticCurve):
        self.curve = curve
    
    def sign(self, message: bytes, private_key: int, k: int = None) -> Tuple[int, int]:
        """
        Sign a message.
        
        WARNING: k MUST be random and unique for each signature!
        Reusing k leaks the private key (Sony PS3 hack).
        """
        import hashlib
        import random
        
        # Hash the message
        z = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        z = z % self.curve.n
        
        while True:
            # Generate random k if not provided
            if k is None:
                k = random.randint(1, self.curve.n - 1)
            
            # Compute r = x-coordinate of kG
            kG = k * self.curve.G
            r = kG.x % self.curve.n
            
            if r == 0:
                k = None
                continue
            
            # Compute s = k^(-1) * (z + r*d) mod n
            k_inv = pow(k, self.curve.n - 2, self.curve.n)
            s = (k_inv * (z + r * private_key)) % self.curve.n
            
            if s == 0:
                k = None
                continue
            
            return (r, s)
    
    def verify(self, message: bytes, signature: Tuple[int, int], public_key: Point) -> bool:
        """Verify a signature."""
        import hashlib
        
        r, s = signature
        
        # Check r and s are in valid range
        if not (1 <= r < self.curve.n and 1 <= s < self.curve.n):
            return False
        
        # Hash the message
        z = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        z = z % self.curve.n
        
        # Compute w = s^(-1) mod n
        w = pow(s, self.curve.n - 2, self.curve.n)
        
        # Compute u1 and u2
        u1 = (z * w) % self.curve.n
        u2 = (r * w) % self.curve.n
        
        # Compute u1*G + u2*Q
        point = self.curve.add(u1 * self.curve.G, u2 * public_key)
        
        if point.is_infinity():
            return False
        
        # Verify r == x mod n
        return r == (point.x % self.curve.n)


def demo():
    """Demonstrate elliptic curve operations."""
    print("Elliptic Curve Cryptography Demonstration")
    print("=" * 60)
    
    # Use demo curve for visible calculations
    curve = DEMO_CURVE
    
    print(f"\nCurve: y² = x³ + {curve.a}x + {curve.b} (mod {curve.p})")
    print(f"Generator G = {curve.G}")
    
    # Point addition demonstration
    print("\n" + "-" * 40)
    print("Point Addition")
    
    G = curve.G
    print(f"G = {G}")
    print(f"2G = {2 * G}")
    print(f"3G = {3 * G}")
    print(f"4G = {4 * G}")
    print(f"5G = {5 * G} (should be infinity, order = 5)")
    
    # Verify all points are on curve
    print("\n" + "-" * 40)
    print("Curve Verification")
    for i in range(1, 6):
        P = i * G
        on_curve = curve.is_on_curve(P)
        print(f"{i}G = {P}, on curve: {on_curve}")
    
    # ECDH demonstration
    print("\n" + "-" * 40)
    print("ECDH Key Exchange")
    
    alice = ECDH(curve)
    bob = ECDH(curve)
    
    alice_priv, alice_pub = alice.generate_keypair(2)  # Small numbers for demo
    bob_priv, bob_pub = bob.generate_keypair(3)
    
    print(f"Alice: private={alice_priv}, public={alice_pub}")
    print(f"Bob:   private={bob_priv}, public={bob_pub}")
    
    alice_secret = alice.compute_shared_secret(bob_pub)
    bob_secret = bob.compute_shared_secret(alice_pub)
    
    print(f"Alice's shared secret: {alice_secret}")
    print(f"Bob's shared secret:   {bob_secret}")
    print(f"Secrets match: {alice_secret == bob_secret}")
    
    # ECDSA with secp256k1
    print("\n" + "-" * 40)
    print("ECDSA Signature (secp256k1)")
    
    secp256k1 = create_secp256k1()
    ecdsa = ECDSA(secp256k1)
    
    # Generate keypair
    import random
    private_key = random.randint(1, secp256k1.n - 1)
    public_key = private_key * secp256k1.G
    
    print(f"Private key: {hex(private_key)[:20]}...")
    print(f"Public key: ({hex(public_key.x)[:20]}..., {hex(public_key.y)[:20]}...)")
    
    # Sign message
    message = b"Hello, ECDSA!"
    signature = ecdsa.sign(message, private_key)
    
    print(f"\nMessage: {message}")
    print(f"Signature r: {hex(signature[0])[:20]}...")
    print(f"Signature s: {hex(signature[1])[:20]}...")
    
    # Verify
    valid = ecdsa.verify(message, signature, public_key)
    print(f"Signature valid: {valid}")
    
    # Verify with tampered message
    tampered = b"Hello, ECDS!"
    valid_tampered = ecdsa.verify(tampered, signature, public_key)
    print(f"Valid for tampered message: {valid_tampered}")


if __name__ == "__main__":
    demo()
