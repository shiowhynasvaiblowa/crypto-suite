"""Цифровая подпись на базе RSA-2048 + собственная реализация SHA-256.

Формулы:
- Подписание (закрытый ключ d, n):  S = H(M)^d mod n
- Проверка (открытый ключ e, n):    H(M) == S^e mod n
"""

from typing import Tuple

from .common import CryptoError
from .sha256_custom import sha256_digest


def sign_message(message: bytes, private_key: Tuple[int, int]) -> Tuple[bytes, str]:
    """Формирование электронной цифровой подписи для сообщения.
    Возвращает кортеж (signature_bytes, message_sha256_hex).
    """
    n, d = private_key
    k = (n.bit_length() + 7) // 8
    digest = sha256_digest(message)
    h_int = int.from_bytes(digest, "big")
    if h_int >= n:
        raise CryptoError("Модуль RSA слишком мал для подписи 256-битного хеша.")
    sig_int = pow(h_int, d, n)
    return sig_int.to_bytes(k, "big"), digest.hex()


def verify_signature(
    message: bytes,
    signature: bytes,
    public_key: Tuple[int, int],
) -> Tuple[bool, str, str]:
    """Проверка электронной цифровой подписи открытым ключом.
    Возвращает кортеж (is_valid, expected_hash_hex, recovered_hash_hex).
    """
    n, e = public_key
    k = (n.bit_length() + 7) // 8
    digest = sha256_digest(message)
    expected_hex = digest.hex()

    if len(signature) != k:
        return False, expected_hex, f"<неверная длина подписи: {len(signature)} байт, ожидалось {k}>"

    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False, expected_hex, "<подпись >= n>"

    recovered_int = pow(sig_int, e, n)
    if recovered_int.bit_length() > 256:
        recovered_hex = hex(recovered_int)[2:]
        return False, expected_hex, recovered_hex

    recovered_bytes = recovered_int.to_bytes(32, "big")
    recovered_hex = recovered_bytes.hex()
    return (recovered_bytes == digest), expected_hex, recovered_hex
