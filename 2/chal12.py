"""Cryptopals Challenge 12 — Byte-at-a-time ECB Decryption (Simple)

Given an oracle that appends a secret suffix and encrypts under ECB with
a fixed key, recover the secret byte by byte.

Attack steps:
1. Detect block size by feeding increasing input until output grows.
2. Confirm ECB by detecting repeated blocks.
3. Recover secret byte-by-byte: craft a short input so one unknown byte
   falls into a known block, then brute-force the dictionary.
"""

from base64 import b64decode, b64encode
import os

from Crypto.Cipher import AES

BLOCK_SIZE = 16

# Secret suffix hardcoded from the challenge (b64 decoded)
SECRET_B64 = (
    "Um9sbGluJyBpbiBteSA1LjAK"
    "V2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
    "YnkK"
)
SECRET_SUFFIX = b64decode(SECRET_B64)
KEY = os.urandom(BLOCK_SIZE)


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_length = block_size - (len(data) % block_size)
    return data + bytes([padding_length]) * padding_length


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def oracle(plaintext: bytes) -> bytes:
    """Encrypts plaintext || SECRET_SUFFIX under ECB with a fixed key."""
    return aes_ecb_encrypt(pkcs7_pad(plaintext + SECRET_SUFFIX), KEY)


def detect_block_size() -> int:
    baseline = len(oracle(b""))
    for size in range(1, 256):
        if len(oracle(b"A" * size)) > baseline:
            return len(oracle(b"A" * size)) - baseline
    raise ValueError("failed to detect block size")


def has_repeated_block(data: bytes) -> bool:
    blocks = [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
    return len(blocks) != len(set(blocks))


if __name__ == "__main__":
    # Step 1: detect block size
    bs = detect_block_size()
    print(f"Detected block size: {bs}")

    # Step 2: confirm ECB mode
    probe = b"A" * bs * 4
    print(f"ECB detected: {has_repeated_block(oracle(probe))}")

    # Step 3: determine secret length
    baseline = len(oracle(b""))
    for extra in range(1, bs + 1):
        if len(oracle(b"A" * extra)) > baseline:
            secret_len = baseline - extra
            break
    print(f"Encrypted length (empty input): {baseline}")
    print(f"Secret length: {secret_len}")

    # Step 4: recover secret byte by byte
    recovered = bytearray()
    while True:
        # Craft prefix so target byte is the last byte of a block
        short = bs - 1 - (len(recovered) % bs)
        prefix = b"A" * short

        # Get the target block
        target = oracle(prefix)
        block_idx = len(recovered) // bs
        start = block_idx * bs
        end = start + bs
        if end > len(target):
            break

        # Build dictionary: encrypt prefix + known + guess → compare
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

    print(f"\nRecovered secret ({len(recovered[:secret_len])} bytes):")
    print(bytes(recovered[:secret_len]).decode())
