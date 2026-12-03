"""Автоматические тесты всех 7 криптографических модулей."""

import hashlib
import time
import unittest

from crypto.common import (
    AES_INV_SBOX,
    AES_SBOX,
    CryptoError,
    derive_master_key,
    pad_iso7816_4,
    unpad_iso7816_4,
)
from crypto.ecdh import CURVES, compute_shared_secret, generate_ecdh_keypair
from crypto.feistel import (
    decrypt_block as feistel_dec_blk,
    decrypt_feistel,
    encrypt_block as feistel_enc_blk,
    encrypt_feistel,
    expand_feistel_keys,
)
from crypto.lfsr_stream import decrypt_stream, encrypt_stream
from crypto.rsa_crypto import decrypt_rsa, encrypt_rsa, generate_rsa_keypair
from crypto.rsa_signature import sign_message, verify_signature
from crypto.sha256_custom import avalanche_test, pad_sha256, sha256_hex
from crypto.spn import (
    decrypt_block as spn_dec_blk,
    decrypt_spn,
    encrypt_block as spn_enc_blk,
    encrypt_spn,
    expand_spn_keys,
    pbox_transpose_8x8,
)


class TestCryptoSuite(unittest.TestCase):
    def test_sbox_and_padding(self):
        for i in range(256):
            self.assertEqual(AES_INV_SBOX[AES_SBOX[i]], i)
        for length in (0, 1, 7, 8, 9, 15, 16):
            data = bytes(range(length))
            padded = pad_iso7816_4(data, 8)
            self.assertEqual(len(padded) % 8, 0)
            self.assertEqual(unpad_iso7816_4(padded, 8), data)
        with self.assertRaises(CryptoError):
            unpad_iso7816_4(b"\x01\x02\x03\x04\x05\x06\x07\x08", 8)

    def test_spn(self):
        blk = b"ABCDEFGH"
        self.assertEqual(pbox_transpose_8x8(pbox_transpose_8x8(blk)), blk)
        for bits in (64, 128, 256, 512):
            key = derive_master_key("secret-password", bits, "password")
            rks = expand_spn_keys(key, 16)
            self.assertEqual(len(rks), 17)
            self.assertEqual(spn_dec_blk(spn_enc_blk(blk, rks), rks), blk)
            for mode in ("ECB", "CBC"):
                msg = "Привет, криптография SPN-64! Тест 1234567890".encode("utf-8")
                ct, _ = encrypt_spn(msg, key, mode=mode, rounds=16)
                pt = decrypt_spn(ct, key, mode=mode, rounds=16)
                self.assertEqual(pt, msg)

    def test_feistel(self):
        blk = b"12345678"
        for bits in (64, 128, 256, 512):
            key = derive_master_key("feistel-pass", bits, "password")
            rks = expand_feistel_keys(key, 16)
            self.assertEqual(len(rks), 16)
            self.assertEqual(feistel_dec_blk(feistel_enc_blk(blk, rks), rks), blk)
            for mode in ("ECB", "CBC"):
                msg = "Сеть Фейстеля + AES S-Box + ROL11 ГОСТ".encode("utf-8")
                ct, _ = encrypt_feistel(msg, key, mode=mode, rounds=16)
                pt = decrypt_feistel(ct, key, mode=mode, rounds=16)
                self.assertEqual(pt, msg)

    def test_lfsr_stream(self):
        key = derive_master_key("a51-stream-key", 128, "password")
        msg = "Поточный шифр на 3 регистрах LFSR (GSM A5/1)!".encode("utf-8")
        ct, ks1 = encrypt_stream(msg, key)
        pt, ks2 = decrypt_stream(ct, key)
        self.assertEqual(pt, msg)
        self.assertEqual(ks1, ks2)
        zero_key = b"\x00" * 16
        ct0, _ = encrypt_stream(msg, zero_key)
        pt0, _ = decrypt_stream(ct0, zero_key)
        self.assertEqual(pt0, msg)
        self.assertNotEqual(ct0, msg)

    def test_sha256_matches_fips(self):
        vectors = [
            b"",
            b"abc",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            b"a" * 55,
            b"a" * 56,
            b"a" * 64,
            b"a" * 1000,
            "Тест кириллицы для SHA-256".encode("utf-8"),
        ]
        for v in vectors:
            self.assertEqual(sha256_hex(v), hashlib.sha256(v).hexdigest())
        self.assertEqual(len(pad_sha256(b"abc")), 64)
        av = avalanche_test(b"Hello World", b"Hello world")
        self.assertGreater(av["diff_bits"], 80)

    def test_rsa_and_signature(self):
        t0 = time.time()
        kp = generate_rsa_keypair(2048)
        elapsed = time.time() - t0
        print(f"\n[INFO] RSA-2048 keygen elapsed: {elapsed:.2f}s")
        self.assertEqual(kp.n.bit_length(), 2048)
        self.assertEqual(kp.e, 65537)

        msg = ("Длинное тестовое сообщение для проверки RSA-2048 OAEP-SHA256! " * 6).encode("utf-8")
        ct = encrypt_rsa(msg, (kp.n, kp.e))
        pt = decrypt_rsa(ct, (kp.n, kp.d))
        self.assertEqual(pt, msg)

        sig, h_hex = sign_message(msg, (kp.n, kp.d))
        ok, exp_h, rec_h = verify_signature(msg, sig, (kp.n, kp.e))
        self.assertTrue(ok)
        self.assertEqual(exp_h, h_hex)
        self.assertEqual(rec_h, h_hex)

        tampered = msg[:-1] + bytes([msg[-1] ^ 1])
        ok2, _, _ = verify_signature(tampered, sig, (kp.n, kp.e))
        self.assertFalse(ok2)

    def test_ecdh(self):
        for name, curve in CURVES.items():
            self.assertTrue(curve.is_on_curve(curve.G))
            d_a, q_a = generate_ecdh_keypair(curve)
            d_b, q_b = generate_ecdh_keypair(curve)
            self.assertTrue(curve.is_on_curve(q_a))
            self.assertTrue(curve.is_on_curve(q_b))
            s_a, k_a = compute_shared_secret(curve, d_a, q_b)
            s_b, k_b = compute_shared_secret(curve, d_b, q_a)
            self.assertEqual(s_a, s_b)
            self.assertEqual(k_a, k_b)
            self.assertEqual(len(k_a), 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
