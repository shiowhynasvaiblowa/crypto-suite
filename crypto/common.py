"""Общие криптографические примитивы:
- AES S-Box и обратный INV_SBOX (FIPS PUB 197);
- Паддинг ISO/IEC 7816-4 (0x80 + нули);
- Получение мастер-ключа из пароля (PBKDF2-HMAC-SHA256) или HEX;
- Генерация цепочки раундовых ключей через HMAC-SHA256.
"""

import hashlib
import hmac
import secrets
import struct
from typing import List


# Таблица подстановки AES S-Box (FIPS PUB 197)
AES_SBOX: List[int] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

# Обратная таблица AES INV_SBOX (вычисляется строго из AES_SBOX)
AES_INV_SBOX: List[int] = [0] * 256
for _idx, _val in enumerate(AES_SBOX):
    AES_INV_SBOX[_val] = _idx

DEFAULT_KDF_SALT = b"CryptoSuite-PBKDF2-Salt-v1"
DEFAULT_KDF_ITERATIONS = 100_000


class CryptoError(ValueError):
    """Базовое исключение для ошибок шифрования, паддинга и параметров."""


def pad_iso7816_4(data: bytes, block_size: int = 8) -> bytes:
    """Дополнение по стандарту ISO/IEC 7816-4:
    добавляется байт 0x80, затем байты 0x00 до кратности block_size.
    Если длина уже кратна block_size, добавляется полный блок (0x80 + 0x00 * (block_size - 1)).
    """
    if block_size <= 0:
        raise CryptoError("Размер блока должен быть положительным числом.")
    pad_len = block_size - (len(data) % block_size)
    return data + b"\x80" + b"\x00" * (pad_len - 1)


def unpad_iso7816_4(data: bytes, block_size: int = 8) -> bytes:
    """Удаление дополнения ISO/IEC 7816-4 с проверкой целостности."""
    if not data or len(data) % block_size != 0:
        raise CryptoError(
            f"Некорректная длина расшифрованных данных ({len(data)} байт): "
            f"должна быть кратна {block_size} байтам."
        )
    last_block = data[-block_size:]
    i = block_size - 1
    while i >= 0 and last_block[i] == 0x00:
        i -= 1
    if i < 0 or last_block[i] != 0x80:
        raise CryptoError(
            "Ошибка паддинга ISO/IEC 7816-4: маркер 0x80 не найден. "
            "Возможен неверный ключ, режим шифрования или повреждённый шифротекст."
        )
    return data[: len(data) - block_size + i]


def derive_master_key(
    key_input: str,
    key_bits: int,
    input_mode: str = "password",
    salt: bytes = DEFAULT_KDF_SALT,
) -> bytes:
    """Получение мастер-ключа заданной длины (в битах) из пароля (PBKDF2-HMAC-SHA256) или HEX."""
    if key_bits not in (64, 128, 256, 512):
        raise CryptoError("Длина ключа должна быть 64, 128, 256 или 512 бит.")
    key_bytes = key_bits // 8

    if input_mode == "hex":
        cleaned = "".join(key_input.split())
        if not cleaned:
            raise CryptoError("Ключ в формате HEX не может быть пустым.")
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise CryptoError("Некорректная HEX-строка ключа (допустимы символы 0-9, A-F).") from exc
        if len(raw) != key_bytes:
            raise CryptoError(
                f"Неверная длина HEX-ключа: получено {len(raw) * 8} бит, требуется {key_bits} бит "
                f"({key_bytes * 2} HEX-символов)."
            )
        return raw

    if input_mode == "password":
        if not key_input:
            raise CryptoError("Пароль не может быть пустым.")
        return hashlib.pbkdf2_hmac(
            "sha256",
            key_input.encode("utf-8"),
            salt,
            DEFAULT_KDF_ITERATIONS,
            dklen=key_bytes,
        )

    raise CryptoError(f"Неизвестный режим ввода ключа: {input_mode}")


def generate_round_keys_hmac(
    master_key: bytes,
    num_keys: int,
    round_key_len: int,
    context: bytes,
) -> List[bytes]:
    """Генерация цепочки раундовых ключей через HMAC-SHA256."""
    if round_key_len > 32:
        raise CryptoError("Длина раундового ключа не может превышать 32 байта (выход SHA-256).")
    keys: List[bytes] = []
    state = master_key
    for idx in range(num_keys):
        msg = state + context + struct.pack(">I", idx)
        tag = hmac.new(master_key, msg, hashlib.sha256).digest()
        keys.append(tag[:round_key_len])
        state = tag
    return keys


def parse_hex_input(hex_str: str, label: str = "данных") -> bytes:
    """Безопасный разбор HEX-строки с игнорированием пробелов и переносов строк."""
    cleaned = "".join(hex_str.split())
    if not cleaned:
        raise CryptoError(f"Поле {label} (HEX) не может быть пустым.")
    if len(cleaned) % 2 != 0:
        raise CryptoError(f"Нечётное количество HEX-символов в поле {label}.")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise CryptoError(f"Некорректный формат HEX в поле {label}.") from exc


def generate_random_hex(bits: int) -> str:
    """Генерация криптостойкого случайного ключа указанной длины в HEX."""
    return secrets.token_bytes(bits // 8).hex().upper()


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Побитовый XOR двух байтовых строк одинаковой длины."""
    return bytes(x ^ y for x, y in zip(a, b))
