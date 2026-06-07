#!/usr/bin/env python3
"""
Break RSA moduli by reconstructing the weak PRNG used to generate primes.
PRNG: X_{n+1} = (365 * X_n - 1) mod 2^16, concatenating 16-bit words.
"""
import os, time
from math import gcd
import gmpy2

def parse_frame(filepath):
    with open(filepath, 'rb') as f:
        data = f.read().decode('ascii')
    n = int(data[0:256], 16)
    e = int(data[256:512], 16)
    c = int(data[512:768], 16)
    return n, e, c

BASE2 = '/mnt/d/LAB/crypto/4/附件3-2（发布截获数据）'
intercepted = {i: parse_frame(os.path.join(BASE2, f'Frame{i}')) for i in range(21)}

# Remaining frames to factor
remaining = [5, 9, 13, 14, 17]

def prng_factor_small(n, max_bits=520):
    """
    Try to factor n by generating PRNG bit sequences up to max_bits bits.
    The PRNG uses 16-bit state, generates prime candidates by concatenating 16-bit outputs.
    Returns a factor if found, None otherwise.
    """
    n_gmp = gmpy2.mpz(n)
    for seed in range(1, 65537):
        xn_int = seed
        xn = format(seed, '016b')  # 16-bit binary string

        while len(xn) < max_bits:
            xn_int = (365 * xn_int - 1) % (1 << 16)
            xn += format(xn_int, '016b')

            # Check GCD at each length
            candidate = int(xn, 2)
            if candidate >= n:
                continue

            g = gmpy2.gcd(candidate, n_gmp)
            if g > 1 and g < n:
                return int(g), seed, len(xn)

    return None

def prng_factor_large(n, max_bits=1000):
    """
    For larger moduli, generate bit sequences up to max_bits,
    then check all suffixes (removing bits from the front).
    """
    n_gmp = gmpy2.mpz(n)
    for seed in range(1, 65537):
        xn_int = seed
        xn = format(seed, '016b')

        while len(xn) < max_bits:
            xn_int = (365 * xn_int - 1) % (1 << 16)
            xn += format(xn_int, '016b')

        # Check all suffixes
        test_str = xn
        while len(test_str) > 16:
            candidate = int(test_str, 2)
            if candidate < n:
                g = gmpy2.gcd(candidate, n_gmp)
                if g > 1 and g < n:
                    return int(g), seed, len(test_str)
            test_str = test_str[1:]

    return None

# Try to factor each remaining frame
print("=== PRNG-based factorization ===")
factored_prng = {}

for fidx in remaining:
    n_val = intercepted[fidx][0]
    print(f"\nFrame {fidx}: n bits={n_val.bit_length()}")

    # First try the small factor approach (up to 520 bits)
    print(f"  Trying small factor method...", end=" ", flush=True)
    t0 = time.time()
    result = prng_factor_small(n_val, max_bits=520)
    if result:
        factor, seed, bits = result
        elapsed = time.time() - t0
        print(f"FOUND! factor bits={factor.bit_length()}, seed={seed}, len={bits}, time={elapsed:.1f}s")
        q = n_val // factor
        if factor * q == n_val:
            print(f"  Verified: factor*q == n")
            factored_prng[fidx] = (factor, q, seed)
        continue
    elapsed = time.time() - t0
    print(f"no luck (time={elapsed:.1f}s)")

    # Try the large factor approach
    print(f"  Trying large factor method...", end=" ", flush=True)
    t0 = time.time()
    result = prng_factor_large(n_val, max_bits=1000)
    if result:
        factor, seed, bits = result
        elapsed = time.time() - t0
        print(f"FOUND! factor bits={factor.bit_length()}, seed={seed}, len={bits}, time={elapsed:.1f}s")
        q = n_val // factor
        if factor * q == n_val:
            print(f"  Verified: factor*q == n")
            factored_prng[fidx] = (factor, q, seed)
        continue
    elapsed = time.time() - t0
    print(f"no luck (time={elapsed:.1f}s)")

print("\n=== Results ===")
for fidx, (p, q, seed) in factored_prng.items():
    print(f"Frame {fidx}: p bits={p.bit_length()}, q bits={q.bit_length()}, PRNG seed={seed}")

# Decrypt factored frames
INTERCEPT_MARKER = 0x9876543210abcdef

def unpack_message(m_int):
    m_bytes = int(m_int).to_bytes(128, 'big')
    marker = int.from_bytes(m_bytes[64:72], 'big')
    seq = int.from_bytes(m_bytes[72:76], 'big')
    msg = m_bytes[120:128].decode('ascii', errors='replace')
    return marker, seq, msg

print("\n=== Decrypting PRNG-factored frames ===")
for fidx, (p, q, seed) in factored_prng.items():
    n_val = intercepted[fidx][0]
    e_val = intercepted[fidx][1]
    c_val = intercepted[fidx][2]

    phi = (p - 1) * (q - 1)
    d = pow(e_val, -1, phi)
    m = pow(c_val, d, n_val)
    marker, seq, msg = unpack_message(m)
    print(f"  Frame {fidx}: seq={seq}, msg=\"{msg}\", marker={'OK' if marker == INTERCEPT_MARKER else 'BAD'}")
