"""Cryptopals Challenge 11 — An ECB/CBC Detection Oracle

Build an encryption oracle that randomly chooses ECB or CBC mode,
then write a detector that identifies which mode was used by checking
for repeated blocks (ECB's characteristic weakness).
"""

import os
import random

from Crypto.Cipher import AES

BLOCK_SIZE = 16


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_length = block_size - (len(data) % block_size)
    return data + bytes([padding_length]) * padding_length


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    previous = iv
    ciphertext = bytearray()
    for i in range(0, len(plaintext), BLOCK_SIZE):
        block = plaintext[i:i + BLOCK_SIZE]
        encrypted = aes_ecb_encrypt(xor_bytes(block, previous), key)
        ciphertext.extend(encrypted)
        previous = encrypted
    return bytes(ciphertext)


def encryption_oracle(plaintext: bytes) -> tuple[bytes, str]:
    """Encrypts data under a random key. Returns (ciphertext, actual_mode)."""
    key = os.urandom(BLOCK_SIZE)
    prefix = os.urandom(random.randint(5, 10))
    suffix = os.urandom(random.randint(5, 10))
    padded = pkcs7_pad(prefix + plaintext + suffix)

    if random.getrandbits(1):
        return aes_ecb_encrypt(padded, key), "ECB"
    else:
        iv = os.urandom(BLOCK_SIZE)
        return aes_cbc_encrypt(padded, key, iv), "CBC"


def has_repeated_block(data: bytes, block_size: int = BLOCK_SIZE) -> bool:
    blocks = [data[i:i + block_size] for i in range(0, len(data), block_size)]
    return len(blocks) != len(set(blocks))


def detect_mode(ciphertext: bytes) -> str:
    """Detect ECB by checking for repeated ciphertext blocks."""
    return "ECB" if has_repeated_block(ciphertext) else "CBC"


if __name__ == "__main__":
    # Feed enough repeated data to guarantee a repeat in ECB mode
    trials = 100
    correct = 0
    for _ in range(trials):
        ct, actual = encryption_oracle(b"A" * 64)
        if detect_mode(ct) == actual:
            correct += 1

    print(f"Accuracy: {correct}/{trials} ({100 * correct / trials:.0f}%)")
    print(f"Detection method: check for repeated 16-byte blocks")
    print(f"ECB → repeated blocks visible; CBC → no repeats due to IV chaining")
