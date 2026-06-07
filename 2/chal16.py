"""Cryptopals Challenge 16 — CBC Bit Flipping Attacks

Exploit CBC mode to inject ";admin=true;" into a decrypted plaintext.
The oracle encrypts: "comment1=cooking%20MCs;userdata=" + sanitized_input + ";comment2=..."
The input is sanitized to remove ";" and "=", replacing them with "%3B" and "%3D".

Attack: Flip bits in a ciphertext block to change the corresponding
plaintext in the NEXT block during CBC decryption.
"""

import os

from Crypto.Cipher import AES

BLOCK_SIZE = 16
KEY = os.urandom(BLOCK_SIZE)
IV = os.urandom(BLOCK_SIZE)
PREFIX = b"comment1=cooking%20MCs;userdata="  # 32 bytes = 2 blocks
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_length = block_size - (len(data) % block_size)
    return data + bytes([padding_length]) * padding_length


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_length = data[-1]
    if padding_length <= 0 or padding_length > block_size:
        raise ValueError("invalid padding")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("invalid padding bytes")
    return data[:-padding_length]


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)


def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    previous = iv
    result = bytearray()
    for i in range(0, len(plaintext), BLOCK_SIZE):
        block = plaintext[i:i + BLOCK_SIZE]
        encrypted = aes_ecb_encrypt(xor_bytes(block, previous), key)
        result.extend(encrypted)
        previous = encrypted
    return bytes(result)


def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    previous = iv
    result = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        decrypted = aes_ecb_decrypt(block, key)
        result.extend(xor_bytes(decrypted, previous))
        previous = block
    return bytes(result)


def encrypt_userdata(userdata: bytes) -> bytes:
    sanitized = userdata.replace(b";", b"%3B").replace(b"=", b"%3D")
    plaintext = PREFIX + sanitized + SUFFIX
    return cbc_encrypt(pkcs7_pad(plaintext), KEY, IV)


def is_admin(ciphertext: bytes) -> bool:
    plaintext = pkcs7_unpad(cbc_decrypt(ciphertext, KEY, IV))
    return b";admin=true;" in plaintext


if __name__ == "__main__":
    # PREFIX is 32 bytes = 2 blocks.
    # Our input starts at block 2.
    # We want to change block 2's plaintext to ";admin=true;".
    # By flipping bits in the *previous* ciphertext block (block 1),
    # we control what block 2 decrypts to in CBC mode.
    #
    # Plaintext[block2] = Decrypt(Ciphertext[block2]) XOR Ciphertext[block1]
    #
    # If we XOR Ciphertext[block1] with (known_plaintext XOR desired_plaintext),
    # we get: Decrypt(...) XOR Ciphertext[block1]' = desired_plaintext

    # Pad to align: PREFIX is already block-aligned (32 bytes).
    target = b";admin=true;"
    payload = b"A" * BLOCK_SIZE  # This occupies the first 16 bytes of our input

    ct = bytearray(encrypt_userdata(payload))

    # Block index: block 0 = prefix[0:16], block 1 = prefix[16:32], block 2 = our "AAAA..."
    # We want to change block 2's plaintext from "AAAA..." to ";admin=true;"
    # So we flip bits in block 1 (the previous block of ciphertext)
    for i, desired in enumerate(target):
        ct[BLOCK_SIZE + i] ^= ord("A") ^ desired

    print(f"Before injection - is_admin: {is_admin(encrypt_userdata(payload))}")
    print(f"After injection  - is_admin: {is_admin(bytes(ct))}")
    print(f"\nAttack: flipped bits in ciphertext block 1 to change")
    print(f"plaintext block 2 from 'AAAAAAAAAAAAAAAA' to '{target.decode()}'")
