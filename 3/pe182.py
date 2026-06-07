"""Project Euler Problem 182 — RSA Encryption: Minimizing Unconcealed Messages

p = 1009, q = 3643, n = pq, φ = (p-1)(q-1)

The number of unconcealed messages for a given e is:
    U(e) = (1 + gcd(e-1, p-1)) * (1 + gcd(e-1, q-1))

Find the sum of all e (1 < e < φ, gcd(e, φ) = 1) that minimize U(e).
"""

from math import gcd

p = 1009
q = 3643
phi = (p - 1) * (q - 1)
p1 = p - 1  # 1008
q1 = q - 1  # 3642


def unconcealed_count(e: int) -> int:
    """Number of messages m such that m^e ≡ m (mod n)."""
    return (1 + gcd(e - 1, p1)) * (1 + gcd(e - 1, q1))


if __name__ == "__main__":
    # Step 1: Find the minimum unconcealed count across all valid e
    min_count = float("inf")
    for e in range(2, phi):
        if gcd(e, phi) == 1:
            u = unconcealed_count(e)
            if u < min_count:
                min_count = u

    print(f"Minimum unconcealed messages: {min_count}")

    # Step 2: Sum all e achieving this minimum
    total = 0
    count = 0
    for e in range(2, phi):
        if gcd(e, phi) == 1 and unconcealed_count(e) == min_count:
            total += e
            count += 1
            if count <= 5:
                print(f"  e = {e} (gcd(e-1, 1008)={gcd(e-1, p1)}, gcd(e-1, 3642)={gcd(e-1, q1)})")

    print(f"Number of optimal e: {count}")
    print(f"Sum of all optimal e: {total}")
