from __future__ import annotations

import argparse
import base64
import os
import random
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
from typing import Callable

from Crypto.Cipher import AES


BLOCK_SIZE = 16
DATA_DIR = Path(__file__).resolve().parent / "data"
CHALLENGE_10_DATA = DATA_DIR / "cryptopals_10.txt"
CHALLENGE_12_B64 = (
    "Um9sbGluJyBpbiBteSA1LjAK"
    "V2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
    "YnkK"
)
BAC_MRZ_PARTIAL = "12345678<8<<<1110182<111116?<<<<<<<<<<<<<<<4"
BAC_CIPHERTEXT_B64 = (
    "9MgYwmuPrjiecPMx61O6zIuy3MtIXQQ0E59T3xB6u0Gyf1gYs2i3K9Jx"
    "aa0zj4gTMazJuApwd6+jdyeI5iGHvhQyDHGVlAuYTgJrbFDrfB22Fpil2N"
    "fNnWFBTXyf7SDI"
)

_CHALLENGE_12_SUFFIX = base64.b64decode(CHALLENGE_12_B64)
_CHALLENGE_12_KEY = os.urandom(BLOCK_SIZE)
_CHALLENGE_13_KEY = os.urandom(BLOCK_SIZE)
_CHALLENGE_14_KEY = os.urandom(BLOCK_SIZE)
_CHALLENGE_14_PREFIX = os.urandom(random.randint(8, 48))
_CHALLENGE_16_KEY = os.urandom(BLOCK_SIZE)
_CHALLENGE_16_IV = os.urandom(BLOCK_SIZE)
_CHALLENGE_16_PREFIX = b"comment1=cooking%20MCs;userdata="
_CHALLENGE_16_SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("XOR operands must have equal length")
    return bytes(a ^ b for a, b in zip(left, right))


def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    return [data[index : index + block_size] for index in range(0, len(data), block_size)]


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not 1 <= block_size <= 255:
        raise ValueError("block_size must be in [1, 255]")
    padding_length = block_size - (len(data) % block_size)
    return data + bytes([padding_length]) * padding_length


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("data length must be a non-zero multiple of the block size")

    padding_length = data[-1]
    if padding_length == 0 or padding_length > block_size:
        raise ValueError("invalid PKCS#7 padding length")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("invalid PKCS#7 padding bytes")
    return data[:-padding_length]


def one_zero_unpad(data: bytes) -> bytes:
    index = len(data) - 1
    while index >= 0 and data[index] == 0:
        index -= 1
    if index < 0 or data[index] != 1:
        raise ValueError("invalid 01-00 padding")
    return data[:index]


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    if len(plaintext) % BLOCK_SIZE != 0:
        raise ValueError("ECB plaintext must be block-aligned")
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("ECB ciphertext must be block-aligned")
    return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV must be 16 bytes for AES-CBC")
    if len(plaintext) % BLOCK_SIZE != 0:
        raise ValueError("CBC plaintext must be block-aligned")

    previous = iv
    ciphertext_blocks: list[bytes] = []
    for block in split_blocks(plaintext, BLOCK_SIZE):
        encrypted = aes_ecb_encrypt(xor_bytes(block, previous), key)
        ciphertext_blocks.append(encrypted)
        previous = encrypted
    return b"".join(ciphertext_blocks)


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV must be 16 bytes for AES-CBC")
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("CBC ciphertext must be block-aligned")

    previous = iv
    plaintext_blocks: list[bytes] = []
    for block in split_blocks(ciphertext, BLOCK_SIZE):
        decrypted = aes_ecb_decrypt(block, key)
        plaintext_blocks.append(xor_bytes(decrypted, previous))
        previous = block
    return b"".join(plaintext_blocks)


def has_repeated_block(ciphertext: bytes, block_size: int = BLOCK_SIZE) -> bool:
    blocks = split_blocks(ciphertext, block_size)
    return len(blocks) != len(set(blocks))


def detect_block_size(oracle: Callable[[bytes], bytes]) -> int:
    baseline = len(oracle(b""))
    for size in range(1, 256):
        candidate = len(oracle(b"A" * size))
        if candidate > baseline:
            return candidate - baseline
    raise ValueError("failed to detect block size")


def detect_appended_secret_length(
    oracle: Callable[[bytes], bytes],
    *,
    block_size: int,
    alignment_pad: int = 0,
    controlled_start_block: int = 0,
) -> int:
    baseline = len(oracle(b"A" * alignment_pad))
    for extra in range(1, block_size + 1):
        candidate = len(oracle(b"A" * (alignment_pad + extra)))
        if candidate > baseline:
            return baseline - (controlled_start_block * block_size) - extra
    raise ValueError("failed to detect appended secret length")


def recover_ecb_suffix(
    oracle: Callable[[bytes], bytes],
    *,
    alignment_pad: int = 0,
    controlled_start_block: int = 0,
) -> bytes:
    block_size = detect_block_size(oracle)
    secret_length = detect_appended_secret_length(
        oracle,
        block_size=block_size,
        alignment_pad=alignment_pad,
        controlled_start_block=controlled_start_block,
    )
    probe = b"A" * (alignment_pad + block_size * 6)
    if not has_repeated_block(oracle(probe), block_size):
        raise ValueError("oracle does not appear to be ECB")

    recovered = bytearray()
    while True:
        short_pad = block_size - 1 - (len(recovered) % block_size)
        prefix = b"A" * alignment_pad + b"A" * short_pad
        target = oracle(prefix)

        block_index = controlled_start_block + (len(recovered) // block_size)
        start = block_index * block_size
        end = start + block_size
        if end > len(target):
            break

        dictionary: dict[bytes, int] = {}
        for guess in range(256):
            attempt = oracle(prefix + recovered + bytes([guess]))
            dictionary[attempt[start:end]] = guess

        matched = dictionary.get(target[start:end])
        if matched is None:
            break
        recovered.append(matched)

    return bytes(recovered[:secret_length])


_MRZ_WEIGHTS = (7, 3, 1)


def mrz_value(character: str) -> int:
    if character.isdigit():
        return int(character)
    if "A" <= character <= "Z":
        return ord(character) - ord("A") + 10
    if character == "<":
        return 0
    raise ValueError(f"unsupported MRZ character: {character!r}")


def mrz_check_digit(field: str) -> str:
    total = sum(mrz_value(character) * _MRZ_WEIGHTS[index % 3] for index, character in enumerate(field))
    return str(total % 10)


def adjust_odd_parity(data: bytes) -> bytes:
    output = bytearray()
    for value in data:
        candidate = value & 0xFE
        if candidate.bit_count() % 2 == 0:
            candidate |= 1
        output.append(candidate)
    return bytes(output)


@dataclass(frozen=True)
class BacResult:
    missing_char: str
    mrz_information: str
    kenc_hex: str
    plaintext: str
    codeword: str


def solve_bac_epassport() -> BacResult:
    missing_char = mrz_check_digit("111116")
    mrz_line = BAC_MRZ_PARTIAL.replace("?", missing_char, 1)
    mrz_information = mrz_line[0:10] + mrz_line[13:20] + mrz_line[21:28]

    key_seed = sha1(mrz_information.encode("ascii")).digest()[:16]
    kenc = adjust_odd_parity(sha1(key_seed + b"\x00\x00\x00\x01").digest()[:16])

    ciphertext = base64.b64decode(BAC_CIPHERTEXT_B64)
    plaintext = aes_cbc_decrypt(ciphertext, kenc, b"\x00" * BLOCK_SIZE)
    decoded = one_zero_unpad(plaintext).decode("utf-8")
    codeword = decoded.rsplit(": ", maxsplit=1)[-1]

    return BacResult(
        missing_char=missing_char,
        mrz_information=mrz_information,
        kenc_hex=kenc.hex(),
        plaintext=decoded,
        codeword=codeword,
    )


def solve_challenge_09() -> bytes:
    return pkcs7_pad(b"YELLOW SUBMARINE", 20)


def solve_challenge_10() -> bytes:
    ciphertext = base64.b64decode(CHALLENGE_10_DATA.read_text(encoding="utf-8"))
    plaintext = aes_cbc_decrypt(ciphertext, b"YELLOW SUBMARINE", b"\x00" * BLOCK_SIZE)
    return pkcs7_unpad(plaintext)


def challenge_11_encryption_oracle(plaintext: bytes) -> tuple[bytes, str]:
    key = os.urandom(BLOCK_SIZE)
    prefix = os.urandom(random.randint(5, 10))
    suffix = os.urandom(random.randint(5, 10))
    padded = pkcs7_pad(prefix + plaintext + suffix)

    if random.getrandbits(1):
        return aes_ecb_encrypt(padded, key), "ECB"

    iv = os.urandom(BLOCK_SIZE)
    return aes_cbc_encrypt(padded, key, iv), "CBC"


def detect_oracle_mode(ciphertext: bytes) -> str:
    return "ECB" if has_repeated_block(ciphertext) else "CBC"


def solve_challenge_11(trials: int = 100) -> tuple[int, int]:
    correct = 0
    for _ in range(trials):
        ciphertext, actual_mode = challenge_11_encryption_oracle(b"A" * 64)
        correct += detect_oracle_mode(ciphertext) == actual_mode
    return correct, trials


def challenge_12_oracle(plaintext: bytes) -> bytes:
    return aes_ecb_encrypt(pkcs7_pad(plaintext + _CHALLENGE_12_SUFFIX), _CHALLENGE_12_KEY)


def solve_challenge_12() -> bytes:
    return recover_ecb_suffix(challenge_12_oracle)


def parse_kv(encoded: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for pair in encoded.decode("latin-1").split("&"):
        key, value = pair.split("=", maxsplit=1)
        result[key] = value
    return result


def profile_for(email: bytes) -> bytes:
    sanitized = email.replace(b"&", b"").replace(b"=", b"")
    return b"email=" + sanitized + b"&uid=10&role=user"


def encrypt_profile(email: bytes) -> bytes:
    return aes_ecb_encrypt(pkcs7_pad(profile_for(email)), _CHALLENGE_13_KEY)


def decrypt_profile(ciphertext: bytes) -> dict[str, str]:
    plaintext = pkcs7_unpad(aes_ecb_decrypt(ciphertext, _CHALLENGE_13_KEY))
    return parse_kv(plaintext)


def solve_challenge_13() -> dict[str, str]:
    admin_block_email = b"A" * 10 + pkcs7_pad(b"admin")
    admin_block = split_blocks(encrypt_profile(admin_block_email))[1]

    base_ciphertext = encrypt_profile(b"A" * 13)
    forged = base_ciphertext[: BLOCK_SIZE * 2] + admin_block
    return decrypt_profile(forged)


def challenge_14_oracle(plaintext: bytes) -> bytes:
    message = _CHALLENGE_14_PREFIX + plaintext + _CHALLENGE_12_SUFFIX
    return aes_ecb_encrypt(pkcs7_pad(message), _CHALLENGE_14_KEY)


def find_prefix_alignment(oracle: Callable[[bytes], bytes], block_size: int) -> tuple[int, int]:
    marker = b"B" * block_size * 3
    for pad_length in range(block_size):
        ciphertext = oracle(b"A" * pad_length + marker)
        blocks = split_blocks(ciphertext, block_size)
        for index in range(len(blocks) - 2):
            if blocks[index] == blocks[index + 1] == blocks[index + 2]:
                return pad_length, index
    raise ValueError("failed to align the random prefix")


def solve_challenge_14() -> bytes:
    block_size = detect_block_size(challenge_14_oracle)
    alignment_pad, controlled_start_block = find_prefix_alignment(challenge_14_oracle, block_size)
    return recover_ecb_suffix(
        challenge_14_oracle,
        alignment_pad=alignment_pad,
        controlled_start_block=controlled_start_block,
    )


def solve_challenge_15() -> tuple[bytes, int]:
    valid = pkcs7_unpad(b"ICE ICE BABY\x04\x04\x04\x04")
    invalid_count = 0
    for candidate in (
        b"ICE ICE BABY\x05\x05\x05\x05",
        b"ICE ICE BABY\x01\x02\x03\x04",
    ):
        try:
            pkcs7_unpad(candidate)
        except ValueError:
            invalid_count += 1
    return valid, invalid_count


def challenge_16_encrypt(userdata: bytes) -> bytes:
    sanitized = userdata.replace(b";", b"%3B").replace(b"=", b"%3D")
    plaintext = _CHALLENGE_16_PREFIX + sanitized + _CHALLENGE_16_SUFFIX
    return aes_cbc_encrypt(pkcs7_pad(plaintext), _CHALLENGE_16_KEY, _CHALLENGE_16_IV)


def challenge_16_is_admin(ciphertext: bytes) -> bool:
    plaintext = pkcs7_unpad(aes_cbc_decrypt(ciphertext, _CHALLENGE_16_KEY, _CHALLENGE_16_IV))
    return b";admin=true;" in plaintext


def solve_challenge_16() -> bytes:
    alignment_pad = (-len(_CHALLENGE_16_PREFIX)) % BLOCK_SIZE
    payload = b"A" * (alignment_pad + BLOCK_SIZE)
    ciphertext = bytearray(challenge_16_encrypt(payload))

    target = b";admin=true;"
    target_block_plaintext_offset = len(_CHALLENGE_16_PREFIX) + alignment_pad
    target_block = target_block_plaintext_offset // BLOCK_SIZE
    previous_block_offset = (target_block - 1) * BLOCK_SIZE

    for index, desired in enumerate(target):
        ciphertext[previous_block_offset + index] ^= ord("A") ^ desired

    return bytes(ciphertext)


def run_all() -> dict[str, object]:
    return {
        "bac": solve_bac_epassport(),
        "challenge_09": solve_challenge_09(),
        "challenge_10": solve_challenge_10(),
        "challenge_11": solve_challenge_11(),
        "challenge_12": solve_challenge_12(),
        "challenge_13": solve_challenge_13(),
        "challenge_14": solve_challenge_14(),
        "challenge_15": solve_challenge_15(),
        "challenge_16": challenge_16_is_admin(solve_challenge_16()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Solve the BAC task and Cryptopals Set 2 lab tasks.")
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Print concise one-line results instead of longer plaintext excerpts.",
    )
    args = parser.parse_args()

    results = run_all()
    bac = results["bac"]
    challenge_10 = results["challenge_10"]
    challenge_12 = results["challenge_12"]
    challenge_14 = results["challenge_14"]

    print(f"BAC missing MRZ character: {bac.missing_char}")
    print(f"BAC KENC: {bac.kenc_hex}")
    print(f"BAC code word: {bac.codeword}")
    print(f"Challenge 09 padded bytes: {results['challenge_09']!r}")
    print(f"Challenge 11 oracle accuracy: {results['challenge_11'][0]}/{results['challenge_11'][1]}")
    print(f"Challenge 13 forged profile: {results['challenge_13']}")
    print(f"Challenge 15 valid/unrejected count: {results['challenge_15']}")
    print(f"Challenge 16 admin forged: {results['challenge_16']}")

    if args.summary_only:
        print(f"Challenge 10 first line: {challenge_10.splitlines()[0].decode('utf-8')}")
        print(f"Challenge 12 recovered first line: {challenge_12.splitlines()[0].decode('utf-8')}")
        print(f"Challenge 14 recovered first line: {challenge_14.splitlines()[0].decode('utf-8')}")
        return

    print()
    print("BAC plaintext:")
    print(bac.plaintext)
    print()
    print("Challenge 10 first three lines:")
    for line in challenge_10.decode("utf-8").splitlines()[:3]:
        print(line)
    print()
    print("Challenge 12 recovered text:")
    print(challenge_12.decode("utf-8"))
    print()
    print("Challenge 14 recovered text:")
    print(challenge_14.decode("utf-8"))


if __name__ == "__main__":
    main()
