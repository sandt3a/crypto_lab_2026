from base64 import b64encode

def xor(a, b):
    a = bytes.fromhex(a)
    b = bytes.fromhex(b)
    assert(len(a) == len(b))
    c = bytes(a[i] ^ b[i] for i in range(len(a)))
    return c.hex()

a = '1c0111001f010100061a024b53535009181c'
b = '686974207468652062756c6c277320657965'
print(xor(a, b))
