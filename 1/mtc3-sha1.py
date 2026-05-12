import hashlib
import itertools

target = '67ae1a64661ac8b4494666f58c4822408dd0a3e4'

# 8 keys, each with 2 variants (unshifted / shifted)
# German QWERTZ keyboard
pairs = [
    ['q', 'Q'],      # Q key
    ['w', 'W'],      # W key
    ['5', '%'],      # 5 key
    ['8', '('],      # 8 key
    ['0', '='],      # 0 key
    ['i', 'I'],      # I key
    ['+', '*'],      # +/*/~ key (unshifted +, shifted *)
    ['n', 'N'],      # N key
]

# 2^8 = 256 variants, then 8! = 40320 permutations = ~10M total
for choices in itertools.product(*pairs):
    for perm in itertools.permutations(choices, 8):
        pwd = ''.join(perm)
        if hashlib.sha1(pwd.encode()).hexdigest() == target:
            print(f'Password: {pwd}')
            exit()
