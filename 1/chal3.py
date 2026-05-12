s = bytes.fromhex('1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736')

FREQ = 'ETAOIN SHRDLU'

def score(text: bytes) -> float:
    return sum(chr(b).upper() in FREQ for b in text)

best = max(
    (bytes(b ^ key for b in s) for key in range(256)),
    key=score,
)

print(best)
