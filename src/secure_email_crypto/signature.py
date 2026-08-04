"""Educational ElGamal digital signature implementation."""

from __future__ import annotations

import hashlib
import math
import secrets


class ElGamalSignature:
    """ElGamal signature scheme for demonstrating signing and verification.

    The compact parameters are intentionally chosen for a fast classroom demo
    and are not suitable for production use.
    """

    def __init__(self, prime: int = 2_147_483_647, generator: int = 7) -> None:
        self.prime = prime
        self.generator = generator
        self.private_key = secrets.randbelow(prime - 2) + 1
        self.public_key = pow(generator, self.private_key, prime)

    @staticmethod
    def _hash(message: bytes) -> int:
        return int.from_bytes(hashlib.sha256(message).digest(), "big")

    def sign(self, message: bytes) -> tuple[int, int]:
        message_hash = self._hash(message)
        while True:
            ephemeral = secrets.randbelow(self.prime - 2) + 1
            if math.gcd(ephemeral, self.prime - 1) == 1:
                break
        r = pow(self.generator, ephemeral, self.prime)
        inverse = pow(ephemeral, -1, self.prime - 1)
        s = (inverse * (message_hash - self.private_key * r)) % (self.prime - 1)
        return r, s

    def verify(self, message: bytes, signature: tuple[int, int], public_key: int) -> bool:
        r, s = signature
        if not (0 < r < self.prime and 0 < s < self.prime - 1):
            return False
        expected = pow(self.generator, self._hash(message), self.prime)
        actual = (pow(public_key, r, self.prime) * pow(r, s, self.prime)) % self.prime
        return expected == actual
