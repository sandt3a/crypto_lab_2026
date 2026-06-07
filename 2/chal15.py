"""Cryptopals Challenge 15 — PKCS#7 Padding Validation

Write a function that validates and strips PKCS#7 padding.
Raise an exception on invalid padding.

Valid:   "ICE ICE BABY\x04\x04\x04\x04" → "ICE ICE BABY"
Invalid: "ICE ICE BABY\x05\x05\x05\x05" → raise ValueError
Invalid: "ICE ICE BABY\x01\x02\x03\x04" → raise ValueError
"""

BLOCK_SIZE = 16


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("data length must be a non-zero multiple of block size")

    padding_length = data[-1]
    if padding_length == 0 or padding_length > block_size:
        raise ValueError(f"invalid PKCS#7 padding length: {padding_length}")

    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("invalid PKCS#7 padding bytes")

    return data[:-padding_length]


if __name__ == "__main__":
    # Valid case
    valid = pkcs7_unpad(b"ICE ICE BABY\x04\x04\x04\x04")
    print(f"Valid:   {b'ICE ICE BABY\\x04\\x04\\x04\\x04'} → {valid}")

    # Invalid cases
    tests = [
        b"ICE ICE BABY\x05\x05\x05\x05",
        b"ICE ICE BABY\x01\x02\x03\x04",
    ]
    for test in tests:
        try:
            pkcs7_unpad(test)
            print(f"Invalid: {test} → NO ERROR (bug!)")
        except ValueError as e:
            print(f"Invalid: {test} → ValueError: {e}")
