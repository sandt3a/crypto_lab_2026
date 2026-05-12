def repeating_key_xor(plaintext: bytes, key: bytes) -> bytes:
    return bytes(plaintext[i] ^ key[i % len(key)] for i in range(len(plaintext)))

plaintext = b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
key = b'ICE'

ciphertext = repeating_key_xor(plaintext, key)
print(ciphertext.hex())
