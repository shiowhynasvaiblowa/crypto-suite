"""Поточный шифр на базе трёх LFSR с мажоритарным тактированием (GSM A5/1).

Спецификация:
- Секретный ключ: 128 бит (16 байт) — PBKDF2-HMAC-SHA256 или HEX.
- 3 регистра сдвига с примитивными многочленами над GF(2) из GSM A5/1:
    R1 (19 бит): x^19 + x^18 + x^17 + x^14 + 1 (отводы: 18, 17, 16, 13; синхробит: 8)
    R2 (22 бита): x^22 + x^21 + 1              (отводы: 21, 20;         синхробит: 10)
    R3 (23 бита): x^23 + x^22 + x^21 + x^8 + 1 (отводы: 22, 21, 20, 7;  синхробит: 10)
- Инициализация: загрузка 128 бит ключа побитово в регистры, защита от нулевого состояния,
  затем 100 холостых тактов с мажоритарным управлением.
"""

from typing import Tuple

from .common import CryptoError


class A51Generator:
    """Генератор псевдослучайной гаммы на базе 3 LFSR по спецификации GSM A5/1."""

    R1_LEN, R1_MASK, R1_CLK = 19, (1 << 19) - 1, 8
    R1_TAPS = (18, 17, 16, 13)

    R2_LEN, R2_MASK, R2_CLK = 22, (1 << 22) - 1, 10
    R2_TAPS = (21, 20)

    R3_LEN, R3_MASK, R3_CLK = 23, (1 << 23) - 1, 10
    R3_TAPS = (22, 21, 20, 7)

    WARMUP_CYCLES = 100

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise CryptoError("Поточный шифр LFSR требует ключ длиной ровно 128 бит (16 байт).")
        self.r1 = 0
        self.r2 = 0
        self.r3 = 0
        self._initialize(key)

    @staticmethod
    def _clock_reg(reg: int, mask: int, taps: Tuple[int, ...], inject_bit: int = 0) -> int:
        fb = inject_bit
        for t in taps:
            fb ^= (reg >> t) & 1
        return ((reg << 1) & mask) | fb

    def _majority(self) -> int:
        c1 = (self.r1 >> self.R1_CLK) & 1
        c2 = (self.r2 >> self.R2_CLK) & 1
        c3 = (self.r3 >> self.R3_CLK) & 1
        return (c1 & c2) | (c1 & c3) | (c2 & c3)

    def _clock_irregular(self) -> None:
        maj = self._majority()
        if ((self.r1 >> self.R1_CLK) & 1) == maj:
            self.r1 = self._clock_reg(self.r1, self.R1_MASK, self.R1_TAPS)
        if ((self.r2 >> self.R2_CLK) & 1) == maj:
            self.r2 = self._clock_reg(self.r2, self.R2_MASK, self.R2_TAPS)
        if ((self.r3 >> self.R3_CLK) & 1) == maj:
            self.r3 = self._clock_reg(self.r3, self.R3_MASK, self.R3_TAPS)

    def _initialize(self, key: bytes) -> None:
        # 1. Регулярное тактирование при загрузке всех 128 бит ключа
        for byte in key:
            for bit_idx in range(7, -1, -1):
                kbit = (byte >> bit_idx) & 1
                self.r1 = self._clock_reg(self.r1, self.R1_MASK, self.R1_TAPS, kbit)
                self.r2 = self._clock_reg(self.r2, self.R2_MASK, self.R2_TAPS, kbit)
                self.r3 = self._clock_reg(self.r3, self.R3_MASK, self.R3_TAPS, kbit)

        # 2. Защита от вырожденного нулевого состояния любого регистра
        if self.r1 == 0:
            self.r1 = 1
        if self.r2 == 0:
            self.r2 = 1
        if self.r3 == 0:
            self.r3 = 1

        # 3. Холостой прогон 100 тактов с неравномерным (мажоритарным) тактированием
        for _ in range(self.WARMUP_CYCLES):
            self._clock_irregular()

    def next_bit(self) -> int:
        self._clock_irregular()
        out1 = (self.r1 >> (self.R1_LEN - 1)) & 1
        out2 = (self.r2 >> (self.R2_LEN - 1)) & 1
        out3 = (self.r3 >> (self.R3_LEN - 1)) & 1
        return out1 ^ out2 ^ out3

    def next_byte(self) -> int:
        val = 0
        for _ in range(8):
            val = (val << 1) | self.next_bit()
        return val

    def keystream(self, length: int) -> bytes:
        return bytes(self.next_byte() for _ in range(length))


def encrypt_stream(plaintext: bytes, key: bytes) -> Tuple[bytes, bytes]:
    """Поточное шифрование: C = P XOR Keystream.
    Возвращает кортеж (ciphertext, keystream_preview_bytes).
    """
    gen = A51Generator(key)
    ks = gen.keystream(len(plaintext))
    cipher = bytes(p ^ k for p, k in zip(plaintext, ks))
    return cipher, ks


def decrypt_stream(ciphertext: bytes, key: bytes) -> Tuple[bytes, bytes]:
    """Поточное расшифрование: P = C XOR Keystream (инволюция XOR).
    Возвращает кортеж (plaintext, keystream_bytes).
    """
    gen = A51Generator(key)
    ks = gen.keystream(len(ciphertext))
    plain = bytes(c ^ k for c, k in zip(ciphertext, ks))
    return plain, ks
