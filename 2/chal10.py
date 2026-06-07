"""Cryptopals Challenge 10 — Implement CBC Mode

Implement AES-128 CBC mode decryption using ECB as the underlying primitive.
Key = "YELLOW SUBMARINE", IV = b'\x00' * 16.
Decrypt the contents of data/cryptopals_10.txt.
"""

from base64 import b64decode

from Crypto.Cipher import AES

BLOCK_SIZE = 16


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    previous = iv
    plaintext = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        decrypted = aes_ecb_decrypt(block, key)
        plaintext.extend(xor_bytes(decrypted, previous))
        previous = block
    return bytes(plaintext)


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_length = data[-1]
    if padding_length == 0 or padding_length > block_size:
        raise ValueError("invalid PKCS#7 padding")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("invalid PKCS#7 padding bytes")
    return data[:-padding_length]


if __name__ == "__main__":
    with open("data/cryptopals_10.txt") as f:
        ciphertext = b64decode(f.read())

    key = b"YELLOW SUBMARINE"
    iv = b"\x00" * BLOCK_SIZE

    plaintext = pkcs7_unpad(aes_cbc_decrypt(ciphertext, key, iv))
    print(plaintext.decode())
