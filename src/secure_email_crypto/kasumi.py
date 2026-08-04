"""Educational KASUMI block cipher and CBC mode implementation.

This module is intended to demonstrate the mechanics of a Feistel cipher,
key scheduling, CBC chaining, and PKCS#7-style padding. It is not intended
for production cryptographic use.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

S7: Final[list[int]] = [
    54, 50, 62, 56, 22, 34, 94, 96, 38, 6, 63, 93, 2, 18, 123, 33,
    55, 113, 39, 114, 21, 67, 65, 12, 47, 73, 46, 27, 25, 111, 124, 81,
    53, 9, 121, 79, 52, 60, 58, 48, 101, 127, 40, 120, 104, 70, 71, 43,
    20, 122, 72, 61, 23, 109, 13, 100, 77, 1, 16, 7, 82, 10, 105, 98,
    117, 116, 76, 11, 89, 106, 0, 125, 118, 99, 86, 69, 30, 57, 126, 87,
    112, 51, 17, 5, 95, 14, 90, 84, 91, 8, 35, 103, 32, 97, 28, 66,
    102, 31, 26, 45, 75, 4, 85, 92, 37, 74, 80, 49, 68, 29, 115, 44,
    64, 107, 108, 24, 110, 83, 36, 78, 42, 19, 15, 41, 88, 119, 59, 3,
]

S9: Final[list[int]] = [
    167,239,161,379,391,334,9,338,38,226,48,358,452,385,90,397,
    183,253,147,331,415,340,51,362,306,500,262,82,216,159,356,177,
    175,241,489,37,206,17,0,333,44,254,378,58,143,220,81,400,
    95,3,315,245,54,235,218,405,472,264,172,494,371,290,399,76,
    165,197,395,121,257,480,423,212,240,28,462,176,406,507,288,223,
    501,407,249,265,89,186,221,428,164,74,440,196,458,421,350,163,
    232,158,134,354,13,250,491,142,191,69,193,425,152,227,366,135,
    344,300,276,242,437,320,113,278,11,243,87,317,36,93,496,27,
    487,446,482,41,68,156,457,131,326,403,339,20,39,115,442,124,
    475,384,508,53,112,170,479,151,126,169,73,268,279,321,168,364,
    363,292,46,499,393,327,324,24,456,267,157,460,488,426,309,229,
    439,506,208,271,349,401,434,236,16,209,359,52,56,120,199,277,
    465,416,252,287,246,6,83,305,420,345,153,502,65,61,244,282,
    173,222,418,67,386,368,261,101,476,291,195,430,49,79,166,330,
    280,383,373,128,382,408,155,495,367,388,274,107,459,417,62,454,
    132,225,203,316,234,14,301,91,503,286,424,211,347,307,140,374,
    35,103,125,427,19,214,453,146,498,314,444,230,256,329,198,285,
    50,116,78,410,10,205,510,171,231,45,139,467,29,86,505,32,
    72,26,342,150,313,490,431,238,411,325,149,473,40,119,174,355,
    185,233,389,71,448,273,372,55,110,178,322,12,469,392,369,190,
    1,109,375,137,181,88,75,308,260,484,98,272,370,275,412,111,
    336,318,4,504,492,259,304,77,337,435,21,357,303,332,483,18,
    47,85,25,497,474,289,100,269,296,478,270,106,31,104,433,84,
    414,486,394,96,99,154,511,148,413,361,409,255,162,215,302,201,
    266,351,343,144,441,365,108,298,251,34,182,509,138,210,335,133,
    311,352,328,141,396,346,123,319,450,281,429,228,443,481,92,404,
    485,422,248,297,23,213,130,466,22,217,283,70,294,360,419,127,
    312,377,7,468,194,2,117,295,463,258,224,447,247,187,80,398,
    284,353,105,390,299,471,470,184,57,200,348,63,204,188,33,451,
    97,30,310,219,94,160,129,493,64,179,263,102,189,207,114,402,
    438,477,387,122,192,42,381,5,145,118,180,449,293,323,136,380,
    43,66,60,455,341,445,202,432,8,237,15,376,436,464,59,461,
]

CONST_CI: Final[list[int]] = [
    0x0123, 0x4567, 0x89AB, 0xCDEF, 0xFEDC, 0xBA98, 0x7654, 0x3210
]

BLOCK_SIZE: Final[int] = 8


def rotl(value: int, amount: int, bits: int = 16) -> int:
    mask = (1 << bits) - 1
    return ((value << amount) | (value >> (bits - amount))) & mask


def pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data:
        raise ValueError("Padded data must not be empty")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size or len(data) < pad_len:
        raise ValueError("Invalid padding length")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding bytes")
    return data[:-pad_len]


class KasumiCipher:
    """KASUMI-style 64-bit block cipher with a 128-bit key."""

    block_size = BLOCK_SIZE

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("KASUMI key must be exactly 16 bytes")
        self._key_words = list(struct.unpack(">8H", key))
        self._subkeys = self._schedule_keys()

    @staticmethod
    def _s7(value: int) -> int:
        return S7[value & 0x7F]

    @staticmethod
    def _s9(value: int) -> int:
        return S9[value & 0x1FF]

    def _fi(self, value: int, ki: int) -> int:
        d9, d7 = value >> 7, value & 0x7F
        k9, k7 = ki >> 7, ki & 0x7F
        left, right = d9, d7
        left = self._s9(left ^ k9) ^ right
        right = self._s7(right ^ k7) ^ (left & 0x7F)
        left = self._s9(left ^ k9) ^ right
        return (left << 7) | right

    def _fo(self, value: int, ko: list[int], ki: list[int]) -> int:
        left, right = value >> 16, value & 0xFFFF
        left ^= self._fi(right ^ ko[0], ki[0])
        right ^= self._fi(left ^ ko[1], ki[1])
        left ^= self._fi(right ^ ko[2], ki[2])
        return (left << 16) | right

    @staticmethod
    def _fl(value: int, kl: list[int]) -> int:
        left, right = value >> 16, value & 0xFFFF
        right_prime = right ^ rotl(left & kl[0], 1)
        left_prime = left ^ rotl(right_prime | kl[1], 1)
        return (left_prime << 16) | right_prime

    def _schedule_keys(self) -> list[dict[str, list[int]]]:
        keys: list[dict[str, list[int]]] = []
        key_words = self._key_words
        for index in range(8):
            keys.append(
                {
                    "KL": [
                        rotl(key_words[index], 1),
                        key_words[(index + 2) % 8] ^ CONST_CI[index],
                    ],
                    "KO": [
                        rotl(key_words[(index + 1) % 8], 5),
                        rotl(key_words[(index + 5) % 8], 8),
                        rotl(key_words[(index + 6) % 8], 13),
                    ],
                    "KI": [
                        key_words[(index + 4) % 8],
                        key_words[(index + 3) % 8],
                        key_words[(index + 7) % 8],
                    ],
                }
            )
        return keys

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_size:
            raise ValueError("KASUMI encrypt_block requires exactly 8 bytes")
        value = int.from_bytes(block, "big")
        left, right = value >> 32, value & 0xFFFFFFFF
        for index, round_key in enumerate(self._subkeys):
            if (index + 1) % 2 == 1:
                f_value = self._fo(
                    self._fl(left, round_key["KL"]),
                    round_key["KO"],
                    round_key["KI"],
                )
            else:
                f_value = self._fl(
                    self._fo(left, round_key["KO"], round_key["KI"]),
                    round_key["KL"],
                )
            left, right = right ^ f_value, left
        return ((left << 32) | right).to_bytes(self.block_size, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_size:
            raise ValueError("KASUMI decrypt_block requires exactly 8 bytes")
        value = int.from_bytes(block, "big")
        left, right = value >> 32, value & 0xFFFFFFFF
        for index in range(7, -1, -1):
            round_key = self._subkeys[index]
            if (index + 1) % 2 == 1:
                f_value = self._fo(
                    self._fl(right, round_key["KL"]),
                    round_key["KO"],
                    round_key["KI"],
                )
            else:
                f_value = self._fl(
                    self._fo(right, round_key["KO"], round_key["KI"]),
                    round_key["KL"],
                )
            left, right = right, left ^ f_value
        return ((left << 32) | right).to_bytes(self.block_size, "big")


@dataclass(slots=True)
class CBCMode:
    """CBC mode wrapper around a cipher that exposes 8-byte block methods."""

    cipher: KasumiCipher
    iv: bytes

    def __post_init__(self) -> None:
        if len(self.iv) != self.cipher.block_size:
            raise ValueError("CBC IV must match the cipher block size")

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = pad(plaintext, self.cipher.block_size)
        previous = self.iv
        output = bytearray()
        for offset in range(0, len(padded), self.cipher.block_size):
            block = padded[offset : offset + self.cipher.block_size]
            chained = bytes(left ^ right for left, right in zip(block, previous))
            encrypted = self.cipher.encrypt_block(chained)
            output.extend(encrypted)
            previous = encrypted
        return bytes(output)

    def decrypt(self, ciphertext: bytes) -> bytes:
        if not ciphertext or len(ciphertext) % self.cipher.block_size != 0:
            raise ValueError("Ciphertext length must be a positive block-size multiple")
        previous = self.iv
        output = bytearray()
        for offset in range(0, len(ciphertext), self.cipher.block_size):
            block = ciphertext[offset : offset + self.cipher.block_size]
            decrypted = self.cipher.decrypt_block(block)
            output.extend(left ^ right for left, right in zip(decrypted, previous))
            previous = block
        return unpad(bytes(output), self.cipher.block_size)
