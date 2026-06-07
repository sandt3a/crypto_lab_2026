"""Cryptopals Challenge 13 — ECB Cut-and-Paste

Exploit ECB mode to craft a ciphertext that decrypts to a profile with
role=admin. The profile parser uses & and = as delimiters, and these
characters are sanitized from the email field.

Attack: Create a block containing "admin" with valid PKCS#7 padding,
then paste it in place of the normal "user" role block.
"""

import os

from Crypto.Cipher import AES

BLOCK_SIZE = 16
KEY = os.urandom(BLOCK_SIZE)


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


def profile_for(email: bytes) -> bytes:
    """Create a user profile string. & and = are stripped from email."""
    sanitized = email.replace(b"&", b"").replace(b"=", b"")
    return b"email=" + sanitized + b"&uid=10&role=user"


def encrypt_profile(email: bytes) -> bytes:
    return aes_ecb_encrypt(pkcs7_pad(profile_for(email)), KEY)


def decrypt_profile(ciphertext: bytes) -> dict[str, str]:
    plaintext = pkcs7_unpad(aes_ecb_decrypt(ciphertext, KEY))
    result = {}
    for pair in plaintext.decode("latin-1").split("&"):
        k, v = pair.split("=", 1)
        result[k] = v
    return result


if __name__ == "__main__":
    # Step 1: Get an encrypted block containing "admin" with PKCS#7 padding.
    # Email = "A"*10 + pkcs7_pad(b"admin")
    #   → profile = "email=AAAAAAAAAA" + "admin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
    #              + "&uid=10&role=user"
    #   → blocks: [email=AAAAAAAAAA] [admin+11*pad] [&uid=10&role=use] [r+padding]
    # Extract block index 1 (the "admin" block) from the ciphertext.
    admin_block_email = b"A" * 10 + pkcs7_pad(b"admin")
    admin_ct_blocks = [
        encrypt_profile(admin_block_email)[i:i + BLOCK_SIZE]
        for i in range(0, len(encrypt_profile(admin_block_email)), BLOCK_SIZE)
    ]
    admin_block = admin_ct_blocks[1]
    print(f"Admin block (hex): {admin_block.hex()}")

    # Step 2: Get a normal profile whose last plaintext block is "user" + padding.
    # email = "A" * 13
    #   → profile = "email=AAAAAAAAAAAAA" + "&uid=10&role=user" = 38 bytes
    #   → blocks: [email=AAAAAAAAAA] [AAA&uid=10&role=] [user+padding]
    # Replace block 2 (index 2, the "user" block) with the admin block.
    base_ct = encrypt_profile(b"A" * 13)
    print(f"Base ciphertext length: {len(base_ct)} bytes ({len(base_ct)//BLOCK_SIZE} blocks)")

    # Step 3: Replace the last block with the admin block
    forged_ct = base_ct[:BLOCK_SIZE * 2] + admin_block

    # Step 4: Decrypt and verify
    profile = decrypt_profile(forged_ct)
    print(f"Forged profile: {profile}")
    print(f"role = '{profile['role']}'")
