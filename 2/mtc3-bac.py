"""MTC3 — AES Key Encoded in the Machine Readable Zone of a European ePassport

Challenge: https://www.mysterytwisterc3.org/en/challenges/level-2/aes-key--encoded-in-the-machine-readable-zone-of-a-european-epassport

The MRZ (Machine Readable Zone) of a European ePassport encodes personal
information including a check digit. Given a partial MRZ line with one
missing check digit, we must:
1. Recover the missing check digit
2. Derive the Basic Access Control (BAC) encryption key (KENC) from the MRZ
3. Decrypt the given ciphertext to reveal the codeword

Key derivation (BAC protocol):
- Extract MRZ_information: DOB + DOB_check + EXP + EXP_check + document_number
- K_seed = SHA1(MRZ_information)[:16]
- K_ENC = SHA1(K_seed + 0x00000001)[:16] with odd parity adjustment
"""

from base64 import b64decode
from dataclasses import dataclass
from hashlib import sha1

from Crypto.Cipher import AES

BLOCK_SIZE = 16

# Partial MRZ line with one missing check digit (marked as "?")
MRZ_PARTIAL = "12345678<8<<<1110182<111116?<<<<<<<<<<<<<<<4"

# Base64-encoded ciphertext from the challenge
CIPHERTEXT_B64 = (
    "9MgYwmuPrjiecPMx61O6zIuy3MtIXQQ0E59T3xB6u0Gyf1gYs2i3K9Jx"
    "aa0zj4gTMazJuApwd6+jdyeI5iGHvhQyDHGVlAuYTgJrbFDrfB22Fpil2N"
    "fNnWFBTXyf7SDI"
)

# MRZ check digit weights: repeatedly applied 7-3-1
_WEIGHTS = (7, 3, 1)


def mrz_value(ch: str) -> int:
    """Convert an MRZ character to its numeric value."""
    if ch.isdigit():
        return int(ch)
    if "A" <= ch <= "Z":
        return ord(ch) - ord("A") + 10
    if ch == "<":
        return 0
    raise ValueError(f"unsupported MRZ character: {ch!r}")


def mrz_check_digit(field: str) -> str:
    """Compute the MRZ check digit for a field using weights 7-3-1."""
    total = sum(
        mrz_value(c) * _WEIGHTS[i % 3] for i, c in enumerate(field)
    )
    return str(total % 10)


def adjust_odd_parity(data: bytes) -> bytes:
    """Ensure each byte has odd parity (required for DES/AES keys in BAC)."""
    result = bytearray()
    for b in data:
        candidate = b & 0xFE  # Clear the LSB
        if candidate.bit_count() % 2 == 0:
            candidate |= 1  # Set LSB to make parity odd
        result.append(candidate)
    return bytes(result)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    previous = iv
    plaintext = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        plaintext.extend(xor_bytes(aes_ecb_decrypt(block, key), previous))
        previous = block
    return bytes(plaintext)


def one_zero_unpad(data: bytes) -> bytes:
    """Remove 01-00 padding: find the 0x01 marker, strip everything after."""
    idx = len(data) - 1
    while idx >= 0 and data[idx] == 0:
        idx -= 1
    if idx < 0 or data[idx] != 1:
        raise ValueError("invalid 01-00 padding")
    return data[:idx]


@dataclass(frozen=True)
class BacResult:
    missing_char: str
    mrz_information: str
    kenc_hex: str
    plaintext: str
    codeword: str


if __name__ == "__main__":
    # Step 1: Recover missing check digit
    # The MRZ line has "111116?" where ? is the check digit for "111116"
    missing_char = mrz_check_digit("111116")
    mrz_line = MRZ_PARTIAL.replace("?", missing_char, 1)
    print(f"MRZ line:   {mrz_line}")
    print(f"Missing check digit: '{missing_char}'")

    # Step 2: Extract MRZ information
    # Format: positions [0:10] = DOB+check, [13:20] = EXP+check, [21:28] = doc number
    mrz_info = mrz_line[0:10] + mrz_line[13:20] + mrz_line[21:28]
    print(f"MRZ info:   {mrz_info}")

    # Step 3: Derive K_ENC
    # K_seed = SHA1(MRZ_information)[:16]
    # K_ENC = SHA1(K_seed + 0x00000001)[:16], with odd parity
    key_seed = sha1(mrz_info.encode("ascii")).digest()[:16]
    kenc = adjust_odd_parity(sha1(key_seed + b"\x00\x00\x00\x01").digest()[:16])
    print(f"K_ENC:      {kenc.hex()}")

    # Step 4: Decrypt the ciphertext with AES-CBC (zero IV)
    ct = b64decode(CIPHERTEXT_B64)
    plaintext = aes_cbc_decrypt(ct, kenc, b"\x00" * BLOCK_SIZE)
    decoded = one_zero_unpad(plaintext).decode("utf-8")
    codeword = decoded.rsplit(": ", maxsplit=1)[-1]

    print(f"\nDecrypted plaintext:")
    print(f"  {decoded}")
    print(f"\nCodeword: {codeword}")
