"""Блочный шифр типа SPN (Substitution-Permutation Network).

Спецификация:
- Размер блока: 64 бита (8 байт).
- Длина мастер-ключа: 64, 128, 256, 512 бит (PBKDF2-HMAC-SHA256 или HEX).
- Число раундов R: >= 8 (по умолчанию 16).
- Раундовые ключи: R + 1 ключей по 64 бита (8 байт), генерация цепочкой HMAC-SHA256.
- S-Box: AES S-Box (FIPS PUB 197) + обратный INV_SBOX.
- P-Box: транспонирование битовой матрицы 8x8 (в последнем раунде не применяется).
- Паддинг: ISO/IEC 7816-4.
- Режимы работы: ECB и CBC со случайным 64-битным IV.
"""

import secrets
from typing import List, Tuple

from .common import (
    AES_INV_SBOX,
    AES_SBOX,
    CryptoError,
    generate_round_keys_hmac,
    pad_iso7816_4,
    unpad_iso7816_4,
    xor_bytes,
)

BLOCK_SIZE = 8  # 64 бита


def pbox_transpose_8x8(block: bytes) -> bytes:
    """P-Box: транспонирование битовой матрицы 8x8.
    Байт r (0..7) — строка матрицы, бит (7 - c) — столбец c (0..7).
    После транспонирования бит (r, c) перемещается на позицию (c, r).
    Является инволюцией: P(P(X)) = X.
    """
    out = bytearray(8)
    for r in range(8):
        byte_val = block[r]
        for c in range(8):
            bit = (byte_val >> (7 - c)) & 1
            if bit:
                out[c] |= 1 << (7 - r)
    return bytes(out)


def expand_spn_keys(master_key: bytes, rounds: int = 16) -> List[bytes]:
    """Генерация R + 1 раундовых ключей длиной 64 бита (8 байт)."""
    if rounds < 8:
        raise CryptoError("Число раундов SPN должно быть не менее 8.")
    return generate_round_keys_hmac(
        master_key=master_key,
        num_keys=rounds + 1,
        round_key_len=BLOCK_SIZE,
        context=b"SPN-64-RK",
    )


def encrypt_block(block: bytes, round_keys: List[bytes]) -> bytes:
    """Шифрование одного 64-битного (8-байтового) блока SPN."""
    if len(block) != BLOCK_SIZE:
        raise CryptoError("Размер блока SPN должен быть ровно 8 байт (64 бита).")
    rounds = len(round_keys) - 1
    if rounds < 8:
        raise CryptoError("Недостаточно раундовых ключей (минимум 9 для 8 раундов).")

    state = block
    # Первые (R - 1) полных раундов: AddRoundKey -> SubBytes -> P-Box
    for r in range(rounds - 1):
        state = xor_bytes(state, round_keys[r])
        state = bytes(AES_SBOX[b] for b in state)
        state = pbox_transpose_8x8(state)

    # Последний раунд (без P-Box): AddRoundKey -> SubBytes
    state = xor_bytes(state, round_keys[rounds - 1])
    state = bytes(AES_SBOX[b] for b in state)

    # Финальное отбеливание (post-whitening)
    state = xor_bytes(state, round_keys[rounds])
    return state


def decrypt_block(block: bytes, round_keys: List[bytes]) -> bytes:
    """Расшифрование одного 64-битного (8-байтового) блока SPN."""
    if len(block) != BLOCK_SIZE:
        raise CryptoError("Размер блока SPN должен быть ровно 8 байт (64 бита).")
    rounds = len(round_keys) - 1
    if rounds < 8:
        raise CryptoError("Недостаточно раундовых ключей (минимум 9 для 8 раундов).")

    # Обращение финального отбеливания и последнего раунда (без P-Box)
    state = xor_bytes(block, round_keys[rounds])
    state = bytes(AES_INV_SBOX[b] for b in state)
    state = xor_bytes(state, round_keys[rounds - 1])

    # Обратные полные раунды от (R - 2) до 0
    for r in range(rounds - 2, -1, -1):
        state = pbox_transpose_8x8(state)  # P-Box — инволюция
        state = bytes(AES_INV_SBOX[b] for b in state)
        state = xor_bytes(state, round_keys[r])

    return state


def encrypt_spn(
    plaintext: bytes,
    master_key: bytes,
    mode: str = "CBC",
    rounds: int = 16,
) -> Tuple[bytes, bytes]:
    """Шифрование произвольных данных алгоритмом SPN в режиме ECB или CBC.
    Возвращает кортеж (ciphertext_with_iv, iv). В режиме ECB iv = b"".
    """
    round_keys = expand_spn_keys(master_key, rounds)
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


def decrypt_spn(
    ciphertext: bytes,
    master_key: bytes,
    mode: str = "CBC",
    rounds: int = 16,
) -> bytes:
    """Расшифрование данных алгоритмом SPN в режиме ECB или CBC."""
    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise CryptoError(
            f"Длина шифротекста ({len(ciphertext)} байт) должна быть ненулевой и кратной {BLOCK_SIZE} байтам."
        )
    round_keys = expand_spn_keys(master_key, rounds)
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
