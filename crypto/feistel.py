"""Блочный шифр типа Сеть Фейстеля (64-битный блок).

Спецификация:
- Размер блока: 64 бита (8 байт), половинки L и R по 32 бита (4 байта).
- Длина мастер-ключа: 64, 128, 256, 512 бит (PBKDF2-HMAC-SHA256 или HEX).
- Число раундов R: >= 8 (по умолчанию 16).
- Раундовые ключи: R ключей по 32 бита (4 байта), генерация цепочкой HMAC-SHA256.
- Раундовая функция F(R, K):
    1) x = R XOR K (32 бита)
    2) По-байтовая замена через AES S-Box (FIPS PUB 197)
    3) Циклический сдвиг влево на 11 бит (как в ГОСТ 28147-89)
- Паддинг: ISO/IEC 7816-4.
- Режимы работы: ECB и CBC со случайным 64-битным IV.
"""

import secrets
import struct
from typing import List, Tuple

from .common import (
    AES_SBOX,
    CryptoError,
    generate_round_keys_hmac,
    pad_iso7816_4,
    unpad_iso7816_4,
    xor_bytes,
)

BLOCK_SIZE = 8       # 64 бита
HALF_BLOCK_SIZE = 4  # 32 бита


def _rotl32(value: int, shift: int) -> int:
    """Циклический сдвиг 32-битного беззнакового целого влево на shift бит."""
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def feistel_f(right_word: int, round_key_word: int) -> int:
    """Раундовая функция F(R, K):
    XOR -> AES S-Box (4 байта) -> циклический сдвиг влево на 11 бит.
    """
    x = right_word ^ round_key_word
    b0 = AES_SBOX[(x >> 24) & 0xFF]
    b1 = AES_SBOX[(x >> 16) & 0xFF]
    b2 = AES_SBOX[(x >> 8) & 0xFF]
    b3 = AES_SBOX[x & 0xFF]
    sub = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    return _rotl32(sub, 11)


def expand_feistel_keys(master_key: bytes, rounds: int = 16) -> List[int]:
    """Генерация R раундовых ключей длиной 32 бита (в виде int)."""
    if rounds < 8:
        raise CryptoError("Число раундов Сети Фейстеля должно быть не менее 8.")
    raw_keys = generate_round_keys_hmac(
        master_key=master_key,
        num_keys=rounds,
        round_key_len=HALF_BLOCK_SIZE,
        context=b"FEISTEL-64-RK",
    )
    return [struct.unpack(">I", k)[0] for k in raw_keys]


def _feistel_core(block: bytes, round_keys: List[int]) -> bytes:
    """Общее ядро Сети Фейстеля: одинаково для зашифрования и расшифрования
    (отличается только порядок раундовых ключей).
    """
    if len(block) != BLOCK_SIZE:
        raise CryptoError("Размер блока Сети Фейстеля должен быть ровно 8 байт (64 бита).")
    if len(round_keys) < 8:
        raise CryptoError("Число раундовых ключей должно быть не менее 8.")

    left, right = struct.unpack(">II", block)
    for rk in round_keys:
        left, right = right, left ^ feistel_f(right, rk)
    # Финальная перестановка половинок обеспечивает полную симметрию шифрования и расшифрования
    return struct.pack(">II", right, left)


def encrypt_block(block: bytes, round_keys: List[int]) -> bytes:
    """Шифрование одного 64-битного блока Сетью Фейстеля."""
    return _feistel_core(block, round_keys)


def decrypt_block(block: bytes, round_keys: List[int]) -> bytes:
    """Расшифрование одного 64-битного блока Сетью Фейстеля (обратный порядок ключей)."""
    return _feistel_core(block, list(reversed(round_keys)))


def encrypt_feistel(
    plaintext: bytes,
    master_key: bytes,
    mode: str = "CBC",
    rounds: int = 16,
) -> Tuple[bytes, bytes]:
    """Шифрование произвольных данных Сетью Фейстеля в режиме ECB или CBC."""
    round_keys = expand_feistel_keys(master_key, rounds)
    padded = pad_iso7816_4(plaintext, BLOCK_SIZE)
    mode_upper = mode.upper()

    if mode_upper in ("ECB", "ESB"):
        out = bytearray()
        for i in range(0, len(padded), BLOCK_SIZE):
            out.extend(encrypt_block(padded[i : i + BLOCK_SIZE], round_keys))
        return bytes(out), b""

    if mode_upper == "CBC":
        iv = secrets.token_bytes(BLOCK_SIZE)
        out = bytearray(iv)
        prev = iv
        for i in range(0, len(padded), BLOCK_SIZE):
            blk = xor_bytes(padded[i : i + BLOCK_SIZE], prev)
            enc = encrypt_block(blk, round_keys)
            out.extend(enc)
            prev = enc
        return bytes(out), iv

    raise CryptoError(f"Неподдерживаемый режим шифрования: {mode}")


def decrypt_feistel(
    ciphertext: bytes,
    master_key: bytes,
    mode: str = "CBC",
    rounds: int = 16,
) -> bytes:
    """Расшифрование данных Сетью Фейстеля в режиме ECB или CBC."""
    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise CryptoError(
            f"Длина шифротекста ({len(ciphertext)} байт) должна быть ненулевой и кратной {BLOCK_SIZE} байтам."
        )
    round_keys = expand_feistel_keys(master_key, rounds)
    mode_upper = mode.upper()

    if mode_upper in ("ECB", "ESB"):
        out = bytearray()
        for i in range(0, len(ciphertext), BLOCK_SIZE):
            out.extend(decrypt_block(ciphertext[i : i + BLOCK_SIZE], round_keys))
        return unpad_iso7816_4(bytes(out), BLOCK_SIZE)

    if mode_upper == "CBC":
        if len(ciphertext) < 2 * BLOCK_SIZE:
            raise CryptoError("Для режима CBC шифротекст должен содержать 8-байтный IV и минимум 1 блок данных.")
        iv = ciphertext[:BLOCK_SIZE]
        body = ciphertext[BLOCK_SIZE:]
        out = bytearray()
        prev = iv
        for i in range(0, len(body), BLOCK_SIZE):
            enc_blk = body[i : i + BLOCK_SIZE]
            dec = decrypt_block(enc_blk, round_keys)
            out.extend(xor_bytes(dec, prev))
            prev = enc_blk
        return unpad_iso7816_4(bytes(out), BLOCK_SIZE)

    raise CryptoError(f"Неподдерживаемый режим шифрования: {mode}")
