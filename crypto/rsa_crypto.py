"""Асимметричный криптоалгоритм RSA-2048 с нуля.

Спецификация:
- Длина модуля n: 2048 бит (p и q — простые числа по 1024 бита).
- Проверка простоты: предварительное отсеивание малыми простыми + тест Миллера — Рабина (40 раундов).
- Открытая экспонента: e = 65537.
- Шифрование сообщений произвольной длины с безопасным дополнением OAEP (на базе собственного SHA-256).
"""

import math
import secrets
from dataclasses import dataclass
from typing import Tuple

from .common import CryptoError
from .sha256_custom import sha256_digest

PUBLIC_EXPONENT = 65537
MILLER_RABIN_ROUNDS = 40

_SMALL_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
    337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509,
    521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613,
    617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709,
    719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821,
    823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919,
    929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
]


@dataclass
class RSAKeyPair:
    n: int
    e: int
    d: int
    p: int
    q: int
    bit_length: int


def is_probable_prime(n: int, rounds: int = MILLER_RABIN_ROUNDS) -> bool:
    """Вероятностный тест простоты Миллера — Рабина."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    r = 0
    d = n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Генерация криптостойкого простого числа заданной битовой длины."""
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate, MILLER_RABIN_ROUNDS):
            return candidate


def generate_rsa_keypair(bits: int = 2048) -> RSAKeyPair:
    """Генерация ключевой пары RSA заданной длины (по умолчанию 2048 бит)."""
    half = bits // 2
    e = PUBLIC_EXPONENT
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            n = p * q
            if n.bit_length() == bits:
                d = pow(e, -1, phi)
                return RSAKeyPair(n=n, e=e, d=d, p=p, q=q, bit_length=bits)


def _mgf1_sha256(seed: bytes, mask_len: int) -> bytes:
    """Функция генерации маски MGF1 на базе собственной реализации SHA-256 (RFC 8017)."""
    out = bytearray()
    counter = 0
    while len(out) < mask_len:
        c_bytes = counter.to_bytes(4, "big")
        out.extend(sha256_digest(seed + c_bytes))
        counter += 1
    return bytes(out[:mask_len])


def _oaep_encode(message: bytes, k: int) -> bytes:
    """Дополнение OAEP-SHA256 (RFC 8017) для блока длины k байт."""
    h_len = 32
    max_msg_len = k - 2 * h_len - 2
    if len(message) > max_msg_len:
        raise CryptoError(f"Длина блока OAEP превышает лимит ({max_msg_len} байт).")
    l_hash = sha256_digest(b"")
    ps = b"\x00" * (max_msg_len - len(message))
    db = l_hash + ps + b"\x01" + message
    seed = secrets.token_bytes(h_len)
    db_mask = _mgf1_sha256(seed, k - h_len - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = _mgf1_sha256(masked_db, h_len)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    return b"\x00" + masked_seed + masked_db


def _oaep_decode(em: bytes, k: int) -> bytes:
    """Снятие дополнения OAEP-SHA256 с проверкой целостности."""
    h_len = 32
    if len(em) != k or k < 2 * h_len + 2:
        raise CryptoError("Некорректный размер расшифрованного блока RSA-OAEP.")
    if em[0] != 0x00:
        raise CryptoError("Ошибка расшифрования RSA-OAEP: неверный стартовый байт (неверный ключ или повреждённый шифротекст).")
    masked_seed = em[1 : 1 + h_len]
    masked_db = em[1 + h_len :]
    seed_mask = _mgf1_sha256(masked_db, h_len)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))
    db_mask = _mgf1_sha256(seed, k - h_len - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask))

    l_hash = sha256_digest(b"")
    if db[:h_len] != l_hash:
        raise CryptoError("Ошибка расшифрования RSA-OAEP: несовпадение контрольного хеша (неверный ключ или повреждённые данные).")

    rest = db[h_len:]
    idx = 0
    while idx < len(rest) and rest[idx] == 0x00:
        idx += 1
    if idx >= len(rest) or rest[idx] != 0x01:
        raise CryptoError("Ошибка расшифрования RSA-OAEP: отсутствует разделитель 0x01.")
    return rest[idx + 1 :]


def encrypt_rsa(plaintext: bytes, public_key: Tuple[int, int]) -> bytes:
    """Шифрование произвольного сообщения открытым ключом (n, e) по схеме RSA-OAEP-SHA256."""
    n, e = public_key
    k = (n.bit_length() + 7) // 8
    max_chunk = k - 2 * 32 - 2
    if max_chunk <= 0:
        raise CryptoError("Слишком малый размер ключа RSA для схемы OAEP.")

    if not plaintext:
        chunks = [b""]
    else:
        chunks = [plaintext[i : i + max_chunk] for i in range(0, len(plaintext), max_chunk)]

    out = bytearray()
    for chunk in chunks:
        em = _oaep_encode(chunk, k)
        m_int = int.from_bytes(em, "big")
        c_int = pow(m_int, e, n)
        out.extend(c_int.to_bytes(k, "big"))
    return bytes(out)


def decrypt_rsa(ciphertext: bytes, private_key: Tuple[int, int]) -> bytes:
    """Расшифрование сообщения закрытым ключом (n, d) по схеме RSA-OAEP-SHA256."""
    n, d = private_key
    k = (n.bit_length() + 7) // 8
    if not ciphertext or len(ciphertext) % k != 0:
        raise CryptoError(
            f"Некорректная длина шифротекста RSA ({len(ciphertext)} байт): должна быть кратна {k} байтам."
        )

    out = bytearray()
    for i in range(0, len(ciphertext), k):
        c_int = int.from_bytes(ciphertext[i : i + k], "big")
        if c_int >= n:
            raise CryptoError("Значение блока шифротекста >= n (некорректные данные).")
        m_int = pow(c_int, d, n)
        em = m_int.to_bytes(k, "big")
        out.extend(_oaep_decode(em, k))
    return bytes(out)
