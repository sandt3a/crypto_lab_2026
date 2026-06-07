"""Cryptopals Challenge 14 — Byte-at-a-time ECB Decryption (Harder)

Same as Challenge 12, but the oracle now prepends a random-length prefix
before our controlled input. We must first align the attacker-controlled
region to a block boundary, then apply the same byte-at-a-time attack.
"""

from base64 import b64decode, b64encode
import os
import random

from Crypto.Cipher import AES

BLOCK_SIZE = 16

SECRET_B64 = (
    "Um9sbGluJyBpbiBteSA1LjAK"
    "V2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
    "YnkK"
)
SECRET_SUFFIX = b64decode(SECRET_B64)
KEY = os.urandom(BLOCK_SIZE)
RANDOM_PREFIX = os.urandom(random.randint(8, 48))


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_length = block_size - (len(data) % block_size)
    return data + bytes([padding_length]) * padding_length


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def oracle(plaintext: bytes) -> bytes:
    return aes_ecb_encrypt(
        pkcs7_pad(RANDOM_PREFIX + plaintext + SECRET_SUFFIX), KEY
    )


def detect_block_size() -> int:
    baseline = len(oracle(b""))
    for size in range(1, 256):
        if len(oracle(b"A" * size)) > baseline:
            return len(oracle(b"A" * size)) - baseline
    raise ValueError("failed to detect block size")


def has_repeated_block(data: bytes) -> bool:
    blocks = [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
    return len(blocks) != len(set(blocks))


def find_prefix_alignment() -> tuple[int, int]:
    """Find (pad_length, first_controlled_block) to align our input."""
    marker = b"B" * BLOCK_SIZE * 3
    for pad_length in range(BLOCK_SIZE):
        ct = oracle(b"A" * pad_length + marker)
        blocks = [ct[i:i + BLOCK_SIZE] for i in range(0, len(ct), BLOCK_SIZE)]
        for idx in range(len(blocks) - 2):
            if blocks[idx] == blocks[idx + 1] == blocks[idx + 2]:
                return pad_length, idx
    raise ValueError("failed to align random prefix")


if __name__ == "__main__":
    print(f"Random prefix length: {len(RANDOM_PREFIX)}")

    # Step 1: detect block size
    bs = detect_block_size()
    print(f"Detected block size: {bs}")

    # Step 2: confirm ECB
    print(f"ECB detected: {has_repeated_block(oracle(b'A' * bs * 4))}")

    # Step 3: find prefix alignment
    pad, ctrl_block = find_prefix_alignment()
    print(f"Alignment pad: {pad}, first controlled block: {ctrl_block}")

    # Step 4: determine secret length
    baseline = len(oracle(b"A" * pad))
    for extra in range(1, bs + 1):
        if len(oracle(b"A" * (pad + extra))) > baseline:
            secret_len = baseline - (ctrl_block * bs) - extra
            break
    else:
        raise ValueError("failed to detect secret length")
    print(f"Secret length: {secret_len}")

    # Step 5: recover byte by byte
    recovered = bytearray()
    while True:
        short = bs - 1 - (len(recovered) % bs)
        prefix = b"A" * pad + b"A" * short

        target = oracle(prefix)
        block_idx = ctrl_block + (len(recovered) // bs)
        start = block_idx * bs
        end = start + bs
        if end > len(target):
            break

        target_block = target[start:end]
        found = False
        for guess in range(256):
            candidate = oracle(prefix + recovered + bytes([guess]))
            if candidate[start:end] == target_block:
                recovered.append(guess)
                found = True
                break

        if not found:
            break

    print(f"\nRecovered secret ({len(recovered)} bytes):")
    print(bytes(recovered[:secret_len]).decode())
