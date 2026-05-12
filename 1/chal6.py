from base64 import b64decode

FREQ = 'ETAOIN SHRDLU'

def score(text: bytes) -> float:
    return sum(chr(b).upper() in FREQ for b in text)

def hamming(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))

def crack_single_byte_xor(ciphertext: bytes) -> int:
    return max(range(256), key=lambda k: score(bytes(b ^ k for b in ciphertext)))

def repeating_key_xor(plaintext: bytes, key: bytes) -> bytes:
    return bytes(plaintext[i] ^ key[i % len(key)] for i in range(len(plaintext)))

with open('6.txt') as f:
    ciphertext = b64decode(f.read())

def key_size_score(k: int) -> float:
    block_count = min(6, len(ciphertext) // k - 1)
    total = 0
    for i in range(block_count):
        total += hamming(ciphertext[i*k:(i+1)*k], ciphertext[(i+1)*k:(i+2)*k])
    return total / (block_count * k)

candidate_sizes = sorted(range(2, 41), key=key_size_score)[:5]
print(f'candidate key sizes: {candidate_sizes}')

# Try each candidate, pick the one with best overall score
best_result = None
best_total_score = -1
best_key = None

for ks in candidate_sizes:
    key = bytes(crack_single_byte_xor(ciphertext[i::ks]) for i in range(ks))
    plaintext = repeating_key_xor(ciphertext, key)
    s = score(plaintext)
    if s > best_total_score:
        best_total_score = s
        best_result = plaintext
        best_key = key

print(f'{best_key = }')
print(best_result.decode())
