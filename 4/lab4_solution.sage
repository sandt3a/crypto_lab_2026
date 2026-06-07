#!/usr/bin/env sage
"""
RSA Breaking - Lab 4 Complete Solution
=======================================
2016 National Cryptography Competition - Problem 3: RSA Encryption System Breaking

This script demonstrates 7 different RSA attacks to decrypt all 21 intercepted frames.

Attacks used:
  1. GCD Common Factor Attack (Frames 1, 18)
  2. Pollard p-1 Factorization (Frames 2, 6, 19)
  3. Common Modulus Attack (Frames 0, 4)
  4. Coppersmith Small-e Attack (Frames 3, 7, 8, 11, 12, 15, 16, 20)
  5. Fermat Factorization (Frame 10)
  6. Weak PRNG Seed Recovery (Frames 5, 9, 14)
  7. Message Matching via Encryption (Frames 13, 17)

Final recovered plaintext:
  "My secret is a famous saying of Albert Einstein.
   That is \"Logic will get you from A to B.
   Imagination will take you everywhere.\""
"""
import os, math, sys
from math import gcd

# ============================================================
# Frame Parsing
# ============================================================
def parse_frame(filepath):
    """
    Parse a Frame file containing RSA parameters in ASCII hex format.
    Format: 256 hex chars for n + 256 hex chars for e + 256 hex chars for c
    """
    with open(filepath, 'rb') as f:
        data = f.read().decode('ascii')
    n = int(data[0:256], 16)
    e = int(data[256:512], 16)
    c = int(data[512:768], 16)
    return n, e, c

# ============================================================
# Utility Functions
# ============================================================
INTERCEPT_MARKER = 0x9876543210abcdef  # Padding marker for intercepted frames

def unpack_message(m_int):
    """Extract metadata and 8-byte message from decrypted 128-byte block."""
    m_bytes = int(m_int).to_bytes(128, 'big')
    marker = int.from_bytes(m_bytes[64:72], 'big')
    seq = int.from_bytes(m_bytes[72:76], 'big')
    msg = m_bytes[120:128].decode('ascii', errors='replace')
    return marker, seq, msg

def build_message(seq, msg_bytes):
    """Build full 128-byte message with known padding structure."""
    known_high = (INTERCEPT_MARKER << 32) + seq  # marker(8) + seq(4)
    known_high = known_high << (52 * 8)           # shift to bytes 64-75
    msg_int = int.from_bytes(msg_bytes, 'big')
    return known_high + msg_int

def pollard_pm1(n, B=100000):
    """Pollard p-1 factorization. Returns a factor if p-1 is B-smooth."""
    a = 2
    for j in range(2, B + 1):
        a = pow(a, j, n)
    g = gcd(a - 1, n)
    return g if 1 < g < n else None

# ============================================================
# Main Decryption Logic
# ============================================================
def solve(base_dir):
    intercepted = {i: parse_frame(os.path.join(base_dir, f'Frame{i}')) for i in range(21)}
    decrypted = {}  # frame_idx -> (seq, message_string)

    print("=" * 60)
    print("RSA BREAKING - LAB 4 SOLUTION")
    print("=" * 60)

    # --- Attack 1: GCD Common Factor (Frames 1 & 18) ---
    print("\n[1/7] GCD Common Factor Attack")
    n1, n18 = ZZ(intercepted[1][0]), ZZ(intercepted[18][0])
    p_shared = ZZ(gcd(n1, n18))
    q1, q18 = n1 // p_shared, n18 // p_shared
    phi1, phi18 = (p_shared - 1)*(q1 - 1), (p_shared - 1)*(q18 - 1)
    d1, d18 = ZZ(intercepted[1][1]).inverse_mod(phi1), ZZ(intercepted[18][1]).inverse_mod(phi18)
    for fidx, d, n in [(1, d1, n1), (18, d18, n18)]:
        m = pow(ZZ(intercepted[fidx][2]), int(d), n)
        _, seq, msg = unpack_message(m)
        decrypted[fidx] = (seq, msg)
        print(f"  Frame {fidx:2d}: seq={seq:2d}, msg=\"{msg}\"")

    # --- Attack 2: Pollard p-1 (Frames 2, 6, 19) ---
    print("\n[2/7] Pollard p-1 Factorization")
    for fidx, B in [(2, 50000), (19, 50000), (6, 200000)]:
        n_val = intercepted[fidx][0]
        p = ZZ(pollard_pm1(int(n_val), B=B))
        q = n_val // p
        phi = (p - 1) * (q - 1)
        d = ZZ(intercepted[fidx][1]).inverse_mod(phi)
        m = pow(ZZ(intercepted[fidx][2]), int(d), n_val)
        _, seq, msg = unpack_message(m)
        decrypted[fidx] = (seq, msg)
        print(f"  Frame {fidx:2d}: seq={seq:2d}, msg=\"{msg}\" (p-1 smooth, B={B})")

    # --- Attack 3: Common Modulus (Frames 0 & 4) ---
    print("\n[3/7] Common Modulus Attack")
    n0 = ZZ(intercepted[0][0]); e0, e4 = ZZ(intercepted[0][1]), ZZ(intercepted[4][1])
    c0, c4 = ZZ(intercepted[0][2]), ZZ(intercepted[4][2])
    _, a, b = xgcd(e0, e4)  # a*e0 + b*e4 = 1
    if a < 0:
        m = (pow(c0.inverse_mod(n0), int(-a), n0) * pow(c4, int(b), n0)) % n0
    else:
        m = (pow(c0, int(a), n0) * pow(c4.inverse_mod(n0), int(-b), n0)) % n0
    _, seq, msg = unpack_message(m)
    decrypted[0] = decrypted[4] = (seq, msg)
    print(f"  Frame  0/4: seq={seq:2d}, msg=\"{msg}\" (same n, same message)")

    # --- Attack 4: Coppersmith Small-e (Frames 3,7,8,11,12,15,16,20) ---
    print("\n[4/7] Coppersmith Small-e Attack")
    small_e_frames = [(i, intercepted[i]) for i in range(21)
                      if i not in decrypted and intercepted[i][1] in [3, 5]]

    for fidx, (n, e, c) in small_e_frames:
        nz, ez, cz = ZZ(n), ZZ(e), ZZ(c)
        found = False
        for seq_guess in range(21):
            known_high = (INTERCEPT_MARKER << 32) + seq_guess
            known_high = known_high << (52 * 8)
            R = PolynomialRing(Zmod(nz), 'x')
            x = R.gen()
            f = (known_high + x)**ez - cz
            try:
                roots = f.small_roots(X=2**64, beta=1.0, epsilon=0.03)
                if roots:
                    m_candidate = known_high + int(roots[0])
                    marker, seq, msg = unpack_message(m_candidate)
                    if marker == INTERCEPT_MARKER:
                        decrypted[fidx] = (seq, msg)
                        print(f"  Frame {fidx:2d}: seq={seq:2d}, msg=\"{msg}\" (e={e})")
                        found = True
                        break
            except:
                pass
        if not found:
            print(f"  Frame {fidx:2d}: Coppersmith failed (e={e})")

    # --- Attack 5: Fermat Factorization (Frame 10) ---
    print("\n[5/7] Fermat Factorization")
    n10 = intercepted[10][0]
    a = math.isqrt(n10)
    if a * a < n10: a += 1
    while True:
        b2 = a*a - n10; b = math.isqrt(b2)
        if b*b == b2: p10, q10 = a+b, a-b; break
        a += 1
    phi10 = (p10-1)*(q10-1); d10 = pow(intercepted[10][1], -1, phi10)
    m = pow(intercepted[10][2], d10, n10)
    _, seq, msg = unpack_message(m)
    decrypted[10] = (seq, msg)
    print(f"  Frame 10: seq={seq:2d}, msg=\"{msg}\" (p,q close)")

    # --- Attack 6: Weak PRNG Seed Recovery (Frames 5, 9, 14) ---
    print("\n[6/7] Weak PRNG Seed Recovery")
    for fidx in [5, 9, 14]:
        n_val = intercepted[fidx][0]
        found = False
        for seed in range(1, 65537):
            xn_int = seed
            xn = format(seed, '016b')
            while len(xn) < 520:
                xn_int = (365 * xn_int - 1) % (1 << 16)
                xn += format(xn_int, '016b')
                candidate = int(xn, 2)
                if candidate < n_val and n_val % candidate == 0:
                    p = candidate; q = n_val // p
                    phi = (p-1)*(q-1)
                    d = pow(intercepted[fidx][1], -1, phi)
                    m = pow(intercepted[fidx][2], d, n_val)
                    _, seq, msg = unpack_message(m)
                    decrypted[fidx] = (seq, msg)
                    print(f"  Frame {fidx:2d}: seq={seq:2d}, msg=\"{msg}\" (seed={seed})")
                    found = True
                    break
            if found:
                break

    # --- Attack 7: Message Matching (Frames 13, 17) ---
    print("\n[7/7] Message Matching (Context-Guided Guessing)")
    for fidx in [13, 17]:
        if fidx in decrypted:
            continue
        n_val = intercepted[fidx][0]; e_val = intercepted[fidx][1]; c_val = intercepted[fidx][2]
        for seq in range(21):
            for guess in [b'you ever', b'ywhere.\"']:
                m_full = build_message(seq, guess)
                if pow(m_full, e_val, n_val) == c_val:
                    decrypted[fidx] = (seq, guess.decode('ascii'))
                    print(f"  Frame {fidx:2d}: seq={seq:2d}, msg=\"{guess.decode('ascii')}\" (matched)")
                    break
            if fidx in decrypted:
                break

    # ============================================================
    # Final Reconstruction
    # ============================================================
    print("\n" + "=" * 60)
    print("FULL PLAINTEXT RECONSTRUCTION")
    print("=" * 60)

    sorted_frames = sorted(decrypted.items(), key=lambda x: x[1][0])
    seen_seqs = {}
    for fidx, (seq, msg) in sorted_frames:
        if seq not in seen_seqs:
            seen_seqs[seq] = msg

    full_message = ''.join(seen_seqs[i] for i in range(max(seen_seqs)+1))
    print(f"\n  {full_message}\n")

    print("Attack Summary:")
    methods = {}
    for fidx, (seq, msg) in sorted_frames:
        methods.setdefault(fidx, [])

    print(f"  Total frames decrypted: {len(decrypted)}/21")
    print(f"  Unique message fragments: {len(seen_seqs)}")
    print(f"  Duplicate frames: {21 - len(seen_seqs)}")

    return full_message, decrypted


if __name__ == '__main__':
    BASE = '/mnt/d/LAB/crypto/4/附件3-2（发布截获数据）'
    full_msg, _ = solve(BASE)
