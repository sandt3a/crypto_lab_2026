Github账号：sandt3a
个人博客关于密码学实验的链接：
实验题目：
1.    http://www.cryptopals.com/sets/1
(1)    Convert hex to base64
(2)    Fixed XOR
(3)    Single-byte XOR cipher
(4)    Detect single-character XOR
(5)    Implement repeating-key XOR
(6)    Break repeating-key XOR
2.    MTC3 Cracking SHA1-Hashed Passwords
https://www.mysterytwisterc3.org/en/challenges/level-2/cracking-sha1-hashed-passwords
实验摘要
学习了简单的XOR加密和爆破hash
题目描述
Cryptopals Set 1
Challenge 1 — Hex to Base64
把一串 hex 转成 Base64 
Challenge 2 — Fixed XOR
两个等长的 hex 串逐字节 XOR，输出 hex
Challenge 3 — Single-byte XOR Cipher
单字节 XOR 暴力破解，256 个 key 全试一遍。按英文常见字母频率（"ETAOIN SHRDLU"）打分，选出得分最高的
Challenge 4 — Detect Single-byte XOR
在几百行密文里找出被单字节 XOR 加密的那一行。复用了 Challenge 3 的评分方法
Challenge 5 — Repeating-key XOR
实现循环密钥 XOR。
Challenge 6 — Break Repeating-key XOR
给了一段 base64 编码的密文，用了未知长度的重复密钥 XOR 加密。
MTC3 Level 2 — Cracking SHA1-Hashed Passwords
题目给了 SHA1 hash 67ae1a64661ac8b4494666f58c4822408dd0a3e4，还有一张键盘指纹图。要求出一个密码。

过程

1. Convert hex to base64

Hex 编码每字符代表 4 bit，Base64 每字符代表 6 bit。转换只需先将 hex 解码为原始 bytes，再编码为 Base64。

代码（chal1.py）：
```python
from base64 import b64encode

s = '49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d'
s = bytes.fromhex(s)
s = b64encode(s)
print(s)
```

结果：
```
b'SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t'
```

2. Fixed XOR

XOR（异或）运算满足：若 a ⊕ b = c，则 a ⊕ c = b。对两个等长 hex 串的每个字节分别做 XOR。

代码（chal2.py）：
```python
def xor(a, b):
    a = bytes.fromhex(a)
    b = bytes.fromhex(b)
    assert(len(a) == len(b))
    c = bytes(a[i] ^ b[i] for i in range(len(a)))
    return c.hex()

a = '1c0111001f010100061a024b53535009181c'
b = '686974207468652062756c6c277320657965'
print(xor(a, b))
```

结果：`746865206b696420646f6e277420706c6179`

错误记录：最初返回时写了 `bytes.fromhex(c)`，但 c 已经是 XOR 结果的原始 bytes 而非 hex 字符串，导致程序报错。改为直接 `.hex()` 返回即可。

3. Single-byte XOR cipher

单字节 XOR 加密：明文的每个字节都与同一个密钥字节 k 做 XOR。由于 k 只有 256 种可能（0~255），可以遍历所有 k，对每个解密结果评分。

评分函数使用英文字母频率：将英文中最常见的字母 "ETAOIN SHRDLU" 作为评分基准（按频率从高到低排列，出现次数越多的字母排在越前）。每命中一个常见字母就加一分。对所有 256 个候选解密结果计算得分，取最高分即为正确答案。

代码（chal3.py）：
```python
s = bytes.fromhex('1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736')

FREQ = 'ETAOIN SHRDLU'

def score(text: bytes) -> float:
    return sum(chr(b).upper() in FREQ for b in text)

best = max(
    (bytes(b ^ key for b in s) for key in range(256)),
    key=score,
)

print(best)
```

结果：`b"Cooking MC's like a pound of bacon"`，密钥 key = 88。

4. Detect single-character XOR

4.txt 中有 327 行 hex 密文，其中只有一行是经过单字节 XOR 加密的英文文本。对每一行做 hex 解码后，用 Challenge 3 的评分方法尝试 256 个 key，全局取最高分的那一行。

代码（chal4.py）：
```python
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
```

结果：`b'Now that the party is jumping\n'`。

错误记录：忘了对每行做 `bytes.fromhex()`，把 hex 字符串当作原始 bytes 进行 XOR，结果全是乱码。

5. Implement repeating-key XOR

Repeating-key XOR（又称 Vigenère 密码的 XOR 版本）使用一个密钥 key，将其循环重复到与明文等长后逐字节 XOR。

加密公式：ciphertext[i] = plaintext[i] ⊕ key[i mod len(key)]

代码（chal5.py）：
```python
def repeating_key_xor(plaintext: bytes, key: bytes) -> bytes:
    return bytes(plaintext[i] ^ key[i % len(key)] for i in range(len(plaintext)))

plaintext = b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
key = b'ICE'

ciphertext = repeating_key_xor(plaintext, key)
print(ciphertext.hex())
```

结果：
```
0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f
```

6. Break repeating-key XOR

破解步骤分为三个阶段：

（1）猜测密钥长度（Key Size）

对每个候选长度 k（2~40），取密文的前 4 个 block（每个长度为 k），计算相邻 block 之间的 Hamming Distance（两个等长字节串中不同 bit 的个数），归一化后取平均。Hamming Distance 越小，说明这两个 block 的明文越可能是相似的自然语言文本。

Hamming Distance 计算公式：
Normalized_Distance(k) = (HD(block1, block2) + HD(block2, block3) + HD(block3, block4)) / (3 × k)

取归一化距离最小的 5 个候选。

（2）破解每个位置的密钥字节

对于某个候选密钥长度 k，将密文按 k 个字节一组切分，转置成 k 列（每列是原始密文中间隔为 k 的字节序列）。每一列都是被同一个密钥字节 XOR 过的序列，可以用单字节 XOR 破解方法（Challenge 3 的评分函数）分别求出每个位置的密钥字节。

（3）解密并选出最优结果

用每个候选密钥解密密文，对解密结果评分，取全局最高分。

代码（chal6.py）：
```python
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

print(f'Key: {best_key}')
print(best_result.decode())
```

结果：
```
Key: b'Terminator X: Bring the noise'
I'm back and I'm ringin' the bell
A rockin' on the mike while the fly girls yell
...
（Vanilla Ice - Play That Funky Music 歌词）
```

错误记录：直接取最小 Hamming Distance 选出的 key size = 2，但实际密钥长度为 29。原因是短 key size 下采样块太短，归一化距离偏低。解决方法：取 top-5 候选，再按最终解密文本质量评分来决出最优。

7. MTC3 Cracking SHA1-Hashed Passwords

题目给了一个 SHA1 hash 值和一张键盘指纹图片（German QWERTZ 布局）。图片中可见指纹的键有：Q、W、N、I、5、8、0、*+~、左右 SHIFT、方向键、小键盘 2468 和回车键。

分析：
- 题目说明"登录后只用方向键导航"，因此方向键上的指纹来自登录后的操作，不属于密码。
- 小键盘 2468 在没有 NumLock 时就是方向键功能，同样属于导航用键。
- 回车键用来提交密码。
- 左右 SHIFT 是修饰键，不直接产生字符。
- 剩下 8 个字符键：Q、W、N、I、5、8、0、*+~，每个键有两种可能输出（按下 SHIFT 或未按 SHIFT）：

| 按键 | 不按 SHIFT | 按下 SHIFT |
|------|-----------|-----------|
| Q    | q         | Q         |
| W    | w         | W         |
| N    | n         | N         |
| I    | i         | I         |
| 5    | 5         | %         |
| 8    | 8         | (         |
| 0    | 0         | =         |
| *+~  | +         | *         |

核心假设：密码由这 8 个键各按一次组成（每个键在密码中出现恰好一次），密码长度为 8。

搜索空间：每个键有 2 种变体 → 2^8 = 256 种字符选择方案。每种方案 8 个字符的全排列 → 8! = 40320 种排列。总候选密码数 = 256 × 40320 ≈ 一千万。对每个候选计算 SHA1 并比对目标 hash。

代码（mtc3-sha1.py）：
```python
import hashlib
import itertools

target = '67ae1a64661ac8b4494666f58c4822408dd0a3e4'

pairs = [
    ['q', 'Q'],
    ['w', 'W'],
    ['5', '%'],
    ['8', '('],
    ['0', '='],
    ['i', 'I'],
    ['+', '*'],
    ['n', 'N'],
]

for choices in itertools.product(*pairs):
    for perm in itertools.permutations(choices, 8):
        pwd = ''.join(perm)
        if hashlib.sha1(pwd.encode()).hexdigest() == target:
            print(f'Password: {pwd}')
            exit()
```

运行约 2.8 秒后得到结果：
```
Password: (Q=win*5
```

密码在键盘上的映射关系：
- `(` ← 8 + SHIFT
- `Q` ← Q + SHIFT
- `=` ← 0 + SHIFT
- `w` ← W（无 SHIFT）
- `i` ← I（无 SHIFT）
- `n` ← N（无 SHIFT）
- `*` ← *+~ + SHIFT
- `5` ← 5（无 SHIFT）

总结

这次实验主要接触了 XOR 加密的几个基本形态：固定 XOR、单字节 XOR、循环密钥 XOR，以及对应的破解方法。

碰到的主要问题：

1. Challenge 2 中把 XOR 结果的 raw bytes 错误地当作 hex 字符串再套了一层 `fromhex()`，原因是对 bytes 和 hex 的关系理解不够清晰：bytes 是二进制数据，hex 是它的字符串表示，XOR 操作的结果天然就是 bytes。

2. Challenge 3 中最初用 `string.printable` 做候选过滤，虽然能跑出正确结果但候选项太多。后来改用字母频率评分，只需一行 `max(key=score)` 就能自动选出最优解，而且这个评分函数可以直接复用到 Challenge 4 和 Challenge 6。

3. Challenge 6 中单独依赖最小 Hamming Distance 选 key size 不可靠（选了 2 而不是 29）。改进方法是取 top-5 候选，分别破解后按解密文本评分重新决出最优。这说明单一启发式指标不够鲁棒，需要结合端到端的评估。

4. MTC3 SHA1 题目中最关键的一步是排除方向键/小键盘/回车/SHIFT 等不产生密码字符的键，把搜索空间从任意长度组合压缩到"8 个键各按一次"。剩下就是 2^8 × 8! ≈ 千万级的穷举，Python 可以轻松在几秒内跑完。

参考文献

[1] Cryptopals Crypto Challenges, Set 1. https://www.cryptopals.com/sets/1
[2] MTC3 Level 2: Cracking SHA1-Hashed Passwords. https://www.mysterytwisterc3.org/en/challenges/level-2/cracking-sha1-hashed-passwords
[3] NIST FIPS 180-1, Secure Hash Standard (SHA-1). https://csrc.nist.gov/publications/detail/fips/180/1/archive/1995-04-17
[4] William Stallings, Cryptography and Network Security: Principles and Practice, 7th Edition, Pearson, 2017.
[5] Wikipedia, Hamming distance. https://en.wikipedia.org/wiki/Hamming_distance
[6] Wikipedia, Letter frequency. https://en.wikipedia.org/wiki/Letter_frequency
[7] German keyboard layout. https://en.wikipedia.org/wiki/German_keyboard_layout
