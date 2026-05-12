def count_repeats(data: bytes, block_size: int = 16) -> int:
    blocks = [data[i:i+block_size] for i in range(0, len(data), block_size)]
    return len(blocks) - len(set(blocks))

with open('8.txt') as f:
    lines = [bytes.fromhex(line.strip()) for line in f]

best = max(lines, key=count_repeats)
print(f'line {lines.index(best)}, repeats = {count_repeats(best)}')
print(best.hex())
