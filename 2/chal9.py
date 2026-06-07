"""Cryptopals Challenge 9 — Implement PKCS#7 Padding

Pad a message to a given block size using PKCS#7.
If block size is N and message is M bytes, pad with (N - M%N) bytes
of value (N - M%N).
"""


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    if not 1 <= block_size <= 255:
        raise ValueError("block_size must be in [1, 255]")
    padding_length = block_size - (len(data) % block_size)
    return data + bytes([padding_length]) * padding_length


if __name__ == "__main__":
    result = pkcs7_pad(b"YELLOW SUBMARINE", 20)
    print(f"Input: b'YELLOW SUBMARINE' (length={len(b'YELLOW SUBMARINE')})")
    print(f"Block size: 20")
    print(f"Padded: {result}")
    print(f"Expected: b'YELLOW SUBMARINE\\x04\\x04\\x04\\x04'")
