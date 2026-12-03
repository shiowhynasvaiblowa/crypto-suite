"""Аналог протокола Диффи — Хеллмана на эллиптических кривых (ECDH).

Реализована полная арифметика точек эллиптической кривой y^2 = x^3 + a*x + b (mod p):
- Проверка принадлежности точки кривой;
- Удвоение точки (Point Doubling);
- Сложение точек (Point Addition);
- Скалярное умножение методом Double-and-Add.

Поддерживаемые стандартные кривые:
- secp256r1 (NIST P-256) — по умолчанию;
- secp256k1 (SEC 2).

Получение 256-битного симметричного ключа: SHA-256(x_coord_32_bytes) на базе собственного SHA-256.
"""

import secrets
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from .common import CryptoError
from .sha256_custom import sha256_hex

Point = Optional[Tuple[int, int]]  # None обозначает бесконечно удалённую точку O


@dataclass(frozen=True)
class EllipticCurve:
    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    h: int

    @property
    def G(self) -> Tuple[int, int]:
        return (self.gx, self.gy)

    def is_on_curve(self, point: Point) -> bool:
        if point is None:
            return True
        x, y = point
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def point_double(self, P: Point) -> Point:
        if P is None:
            return None
        x1, y1 = P
        if y1 == 0:
            return None
        # lambda = (3*x1^2 + a) / (2*y1) mod p
        lam = ((3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)) % self.p
        x3 = (lam * lam - 2 * x1) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def point_add(self, P: Point, Q: Point) -> Point:
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2:
            if (y1 + y2) % self.p == 0:
                return None  # P + (-P) = O
            return self.point_double(P)
        # lambda = (y2 - y1) / (x2 - x1) mod p
        lam = ((y2 - y1) * pow(x2 - x1, -1, self.p)) % self.p
        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def scalar_mult(self, k: int, P: Point) -> Point:
        """Скалярное умножение k * P методом Double-and-Add."""
        if k % self.n == 0 or P is None:
            return None
        if k < 0:
            k = -k
            P = (P[0], (-P[1]) % self.p)

        result: Point = None
        addend: Point = P
        while k > 0:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_double(addend)
            k >>= 1
        return result


# Стандартные кривые 256 бит (SEC 2 / FIPS 186-4)
CURVES: Dict[str, EllipticCurve] = {
    "secp256r1 (NIST P-256)": EllipticCurve(
        name="secp256r1 (NIST P-256)",
        p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        h=1,
    ),
    "secp256k1": EllipticCurve(
        name="secp256k1",
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        a=0,
        b=7,
        gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        h=1,
    ),
}


def generate_ecdh_keypair(curve: EllipticCurve) -> Tuple[int, Tuple[int, int]]:
    """Генерация закрытого ключа d in [1, n-1] и открытой точки Q = d * G."""
    d = secrets.randbelow(curve.n - 1) + 1
    Q = curve.scalar_mult(d, curve.G)
    if Q is None:
        raise CryptoError("Не удалось сгенерировать открытый ключ ECDH.")
    return d, Q


def compute_shared_secret(
    curve: EllipticCurve,
    private_d: int,
    peer_public_Q: Tuple[int, int],
) -> Tuple[Tuple[int, int], str]:
    """Вычисление общей секретной точки S = d * Q_peer и 256-битного симметричного ключа SHA-256(S.x)."""
    if not curve.is_on_curve(peer_public_Q):
        raise CryptoError("Открытый ключ собеседника не лежит на выбранной эллиптической кривой.")
    S = curve.scalar_mult(private_d, peer_public_Q)
    if S is None:
        raise CryptoError("Общая точка выродилась в бесконечно удалённую точку O.")
    x_bytes = S[0].to_bytes(32, "big")
    derived_key_hex = sha256_hex(x_bytes)
    return S, derived_key_hex
