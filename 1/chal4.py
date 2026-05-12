FREQ = 'ETAOIN SHRDLU'

def score(text: bytes) -> float:
    return sum(chr(b).upper() in FREQ for b in text)

best = None
best_score = -1

with open('4.txt') as f:
    for line in f:
        s = bytes.fromhex(line.strip())
        for key in range(256):
            candidate = bytes(b ^ key for b in s)
            s_ = score(candidate)
            if s_ > best_score:
                best_score = s_
                best = candidate

print(best)
