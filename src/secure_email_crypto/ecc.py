"""Minimal elliptic-curve arithmetic and ECDH key agreement."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

Point = tuple[int, int] | None


@dataclass(frozen=True, slots=True)
class EllipticCurve:
    a: int
    b: int
    p: int
    generator: tuple[int, int]
    order: int

    def contains(self, point: Point) -> bool:
        if point is None:
            return True
        x, y = point
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, first: Point, second: Point) -> Point:
        if first is None:
            return second
        if second is None:
            return first
        if not self.contains(first) or not self.contains(second):
            raise ValueError("Point is not on the curve")

        x1, y1 = first
        x2, y2 = second
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if first == second:
            if y1 % self.p == 0:
                return None
            slope = ((3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)) % self.p
        else:
            slope = ((y2 - y1) * pow((x2 - x1) % self.p, -1, self.p)) % self.p
        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        return x3, y3

    def scalar_multiply(self, scalar: int, point: Point) -> Point:
        if scalar < 0:
            raise ValueError("Scalar must be non-negative")
        if not self.contains(point):
            raise ValueError("Point is not on the curve")
        result: Point = None
        addend = point
        while scalar:
            if scalar & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            scalar >>= 1
        return result


SECP192R1 = EllipticCurve(
    a=-3,
    b=2455155546008943817740293915197451784769108058161191238065,
    p=6277101735386680763835789423207666416083908700390324961279,
    generator=(
        602046282375688656758213480587526111916698976636884684818,
        174050332293622031404857552280219410364023488927386650641,
    ),
    order=6277101735386680763835789423176059013767194773182842284081,
)


class ECDHAgent:
    """Participant in an educational ECDH exchange on secp192r1."""

    def __init__(self, curve: EllipticCurve = SECP192R1) -> None:
        self.curve = curve
        self.private_key = secrets.randbelow(curve.order - 1) + 1
        public_key = curve.scalar_multiply(self.private_key, curve.generator)
        if public_key is None:
            raise RuntimeError("Generated invalid public key")
        self.public_key = public_key

    def derive_session_key(self, peer_public_key: tuple[int, int], length: int = 16) -> bytes:
        if not self.curve.contains(peer_public_key):
            raise ValueError("Peer public key is not on the curve")
        shared_point = self.curve.scalar_multiply(self.private_key, peer_public_key)
        if shared_point is None:
            raise ValueError("Invalid ECDH shared point")
        x_coordinate = shared_point[0]
        encoded = x_coordinate.to_bytes((self.curve.p.bit_length() + 7) // 8, "big")
        return hashlib.sha256(encoded).digest()[:length]
