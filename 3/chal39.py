"""Cryptopals Set 5 Challenge 39 — Implement RSA

Implement textbook RSA with:
- Key generation: generate primes p, q → n = pq, φ = (p-1)(q-1)
  Pick e=3 (or 65537), compute d = e^(-1) mod φ
- Encryption: c = m^e mod n
- Decryption: m = c^d mod n

Uses Python's pow() with 3 arguments for modular exponentiation,
and extended Euclidean algorithm for modular inverse.
"""

import random


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Returns (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(a: int, m: int) -> int:
    """Returns x such that a*x ≡ 1 (mod m)."""
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"modular inverse does not exist: gcd({a}, {m}) = {g}")
    return x % m


def is_prime(n: int, k: int = 40) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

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


def generate_prime(bits: int = 64) -> int:
    """Generate a random prime of given bit length."""
    while True:
        candidate = random.getrandbits(bits)
        candidate |= 1  # ensure odd
        if is_prime(candidate):
            return candidate


def generate_rsa_keys(bits: int = 64) -> tuple[tuple[int, int], tuple[int, int]]:
    """Generate RSA public key (e, n) and private key (d, n)."""
    # Generate two distinct primes
    p = generate_prime(bits)
    q = generate_prime(bits)
    while p == q:
        q = generate_prime(bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    # Use e = 3 or 65537
    e = 3
    while gcd(e, phi) != 1:
        e += 2

    d = mod_inverse(e, phi)
    return (e, n), (d, n)


def rsa_encrypt(plaintext: int, pubkey: tuple[int, int]) -> int:
    e, n = pubkey
    if plaintext < 0 or plaintext >= n:
        raise ValueError(f"message {plaintext} out of range [0, {n - 1}]")
    return pow(plaintext, e, n)


def rsa_decrypt(ciphertext: int, privkey: tuple[int, int]) -> int:
    d, n = privkey
    return pow(ciphertext, d, n)


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


if __name__ == "__main__":
    # Generate RSA key pair
    pub, priv = generate_rsa_keys(bits=64)
    e, n = pub
    d, _ = priv

    print(f"Public key:  (e={e}, n={n})")
    print(f"Private key: (d={d}, n={n})")

    # Test with a message
    message = 42
    ciphertext = rsa_encrypt(message, pub)
    decrypted = rsa_decrypt(ciphertext, priv)

    print(f"\nOriginal:  {message}")
    print(f"Encrypted: {ciphertext}")
    print(f"Decrypted: {decrypted}")
    print(f"Match: {message == decrypted}")

    # Test with a longer message (text)
    text = b"Hello, RSA!"
    m = int.from_bytes(text, "big")
    print(f"\nText:      {text.decode()}")
    print(f"As int:    {m}")

    # Need a larger key for this message (more bits)
    pub2, priv2 = generate_rsa_keys(bits=128)
    assert m < pub2[1], "Message too large for key"
    c = rsa_encrypt(m, pub2)
    dec = rsa_decrypt(c, priv2)
    recovered = dec.to_bytes((dec.bit_length() + 7) // 8, "big")
    print(f"Encrypted: {c}")
    print(f"Recovered: {recovered.decode()}")
    print(f"Match: {text == recovered}")
