"""Рабочие экраны для асимметричных алгоритмов: RSA-2048, ЭЦП (RSA+SHA-256), ECDH."""

import threading
import time
import tkinter as tk
from typing import Any

import customtkinter as ctk

from crypto.common import CryptoError, parse_hex_input
from crypto.ecdh import CURVES, compute_shared_secret, generate_ecdh_keypair
from crypto.rsa_crypto import PUBLIC_EXPONENT, decrypt_rsa, encrypt_rsa, generate_rsa_keypair
from crypto.rsa_signature import sign_message, verify_signature

from .theme import (
    StatusBar,
    THEME,
    copy_to_clipboard,
    create_button,
    create_card,
    create_combobox,
    create_entry,
    create_label,
    create_textbox,
    get_textbox_value,
    make_header,
    set_textbox_value,
)
from .theory_window import open_theory_window


def _parse_int_hex(text: str, name: str) -> int:
    cleaned = "".join(text.split())
    if not cleaned:
        raise CryptoError(f"Поле {name} не заполнено. Сгенерируйте ключи.")
    try:
        return int(cleaned, 16)
    except ValueError as exc:
        raise CryptoError(f"Некорректный HEX в поле {name}.") from exc


class RSAFrame(ctk.CTkFrame):
    """Рабочий экран для асимметричного шифра RSA-2048 (OAEP-SHA256)."""

    def __init__(self, parent: Any) -> None:
        super().__init__(parent, fg_color=THEME["bg_main"], corner_radius=0)
        self._generating = False
        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # 0. Шапка
        hdr = make_header(
            self,
            "5. Асимметричный шифр RSA-2048",
            "Ключ 2048 бит (p, q по 1024 бита) • Миллер — Рабин (40 раундов) • e = 65537 • OAEP-SHA256",
            lambda: open_theory_window(self, "rsa"),
        )
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 12))

        # 1. Рабочая карточка
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)
        card.grid_rowconfigure(4, weight=2)
        card.grid_rowconfigure(7, weight=2)

        # Панель генерации ключей
        ktop = ctk.CTkFrame(card, fg_color="transparent")
        ktop.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        ktop.grid_columnconfigure(2, weight=1)

        self.gen_btn = create_button(
            ktop,
            text="Сгенерировать RSA-2048",
            variant="primary",
            command=self._start_keygen,
            width=188,
        )
        self.gen_btn.grid(row=0, column=0, sticky="w")
        create_label(ktop, text="e = 65537 (0x10001)", style="muted", muted=True).grid(
            row=0, column=1, sticky="w", padx=14
        )
        self.key_info_var = tk.StringVar(value="Ключи ещё не сгенерированы")
        create_label(
            ktop, text="", textvariable=self.key_info_var, style="muted", muted=True
        ).grid(row=0, column=2, sticky="e")

        # Две колонки n и d
        cols = ctk.CTkFrame(card, fg_color="transparent")
        cols.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 12))
        cols.grid_columnconfigure(0, weight=1, uniform="rsa_keys")
        cols.grid_columnconfigure(1, weight=1, uniform="rsa_keys")
        cols.grid_rowconfigure(0, weight=1)

        c1 = ctk.CTkFrame(cols, fg_color="transparent")
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        c1.grid_columnconfigure(0, weight=1)
        c1.grid_rowconfigure(1, weight=1)
        create_label(
            c1, text="Открытый модуль n (2048 бит, HEX):", style="muted", muted=True
        ).grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.n_text = create_textbox(c1, mono=True, height=54)
        self.n_text.grid(row=1, column=0, sticky="nsew")

        c2 = ctk.CTkFrame(cols, fg_color="transparent")
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        c2.grid_columnconfigure(0, weight=1)
        c2.grid_rowconfigure(1, weight=1)
        create_label(
            c2, text="Закрытая экспонента d (HEX):", style="muted", muted=True
        ).grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.d_text = create_textbox(c2, mono=True, height=54)
        self.d_text.grid(row=1, column=0, sticky="nsew")

        # Разделитель 1 px
        ctk.CTkFrame(card, fg_color=THEME["border"], height=1).grid(
            row=2, column=0, sticky="ew", padx=14, pady=(0, 8)
        )

        # Ввод
        create_label(
            card,
            text="Входные данные (UTF-8 для зашифрования / HEX для расшифрования):",
            style="muted",
            muted=True,
        ).grid(row=3, column=0, sticky="w", padx=14, pady=(0, 4))
        self.input_text = create_textbox(card, mono=True, height=62)
        self.input_text.grid(row=4, column=0, sticky="nsew", padx=14)
        self.input_text.insert(
            "1.0", "Секретное сообщение для асимметричного шифрования RSA-2048!"
        )

        # Действия
        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=5, column=0, sticky="ew", padx=14, pady=8)
        actions.grid_columnconfigure(3, weight=1)

        create_button(
            actions,
            text="Зашифровать (n, e)",
            variant="primary",
            command=self._encrypt,
            width=162,
        ).grid(row=0, column=0, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Расшифровать (n, d)",
            variant="secondary",
            command=self._decrypt,
            width=168,
        ).grid(row=0, column=1, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Вывод → Ввод",
            variant="secondary",
            command=self._swap_io,
            width=126,
        ).grid(row=0, column=2, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Копировать",
            variant="secondary",
            command=self._copy_output,
            width=110,
        ).grid(row=0, column=4, sticky="e")

        # Результат
        create_label(card, text="Результат:", style="muted", muted=True).grid(
            row=6, column=0, sticky="w", padx=14, pady=(0, 4)
        )
        self.output_text = create_textbox(card, mono=True, readonly=True, height=62)
        self.output_text.grid(row=7, column=0, sticky="nsew", padx=14, pady=(0, 10))

        # Статусная панель
        self.status_bar = StatusBar(
            card,
            idle_text="Нажмите «Сгенерировать RSA-2048» (выполняется в фоновом потоке).",
        )
        self.status_bar.grid(row=8, column=0, sticky="ew", padx=14, pady=(0, 12))

    def _start_keygen(self) -> None:
        if self._generating:
            return
        self._generating = True
        self.gen_btn.configure(state="disabled")
        self.key_info_var.set("Генерация простых чисел p, q (1024 бит)...")
        self.status_bar.set_idle(
            "Выполняется генерация ключевой пары RSA-2048 в фоновом потоке..."
        )

        def worker() -> None:
            t0 = time.perf_counter()
            kp = generate_rsa_keypair(2048)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.after(0, lambda: self._on_keygen_done(kp, elapsed_ms))

        threading.Thread(target=worker, daemon=True).start()

    def _on_keygen_done(self, kp: Any, elapsed_ms: float) -> None:
        self._generating = False
        self.gen_btn.configure(state="normal")
        set_textbox_value(self.n_text, format(kp.n, "X"))
        set_textbox_value(self.d_text, format(kp.d, "X"))
        self.key_info_var.set(f"Готово: {kp.bit_length} бит ({elapsed_ms / 1000:.2f} сек)")
        self.status_bar.set_success(
            "Сгенерирована ключевая пара RSA-2048 (p: 1024 бит, q: 1024 бит)",
            elapsed_ms=elapsed_ms,
        )

    def _encrypt(self) -> None:
        raw_input = get_textbox_value(self.input_text)
        if not raw_input:
            self.status_bar.set_warning("Введите открытый текст для зашифрования.")
            return
        try:
            n = _parse_int_hex(get_textbox_value(self.n_text), "модуля n")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.n_text)
            return

        try:
            t0 = time.perf_counter()
            pt = raw_input.encode("utf-8")
            ct = encrypt_rsa(pt, (n, PUBLIC_EXPONENT))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            set_textbox_value(self.output_text, ct.hex().upper())
            self.status_bar.set_success(
                f"Зашифровано RSA-OAEP-SHA256: {len(ct)} байт ({len(ct) // 256} блок/256 байт)",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.n_text)

    def _decrypt(self) -> None:
        raw_input = get_textbox_value(self.input_text)
        if not raw_input.strip():
            self.status_bar.set_warning("Введите шифротекст (HEX) для расшифрования.")
            return
        try:
            n = _parse_int_hex(get_textbox_value(self.n_text), "модуля n")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.n_text)
            return
        try:
            d = _parse_int_hex(get_textbox_value(self.d_text), "закрытого ключа d")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.d_text)
            return
        try:
            ct = parse_hex_input(raw_input, "шифротекста RSA")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.input_text)
            return

        try:
            t0 = time.perf_counter()
            pt = decrypt_rsa(ct, (n, d))
            try:
                decoded = pt.decode("utf-8")
            except UnicodeDecodeError:
                self.status_bar.set_error(
                    "Расшифрованные данные не являются корректным текстом UTF-8.",
                    target_widget=self.d_text,
                )
                return
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            set_textbox_value(self.output_text, decoded)
            self.status_bar.set_success(
                f"Расшифровано: {len(pt)} байт",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.input_text)

    def _swap_io(self) -> None:
        val = get_textbox_value(self.output_text)
        if not val:
            self.status_bar.set_warning("Поле результата пустое — нечего переносить во ввод.")
            return
        set_textbox_value(self.input_text, val)
        self.status_bar.set_idle("Результат перенесён во ввод.")

    def _copy_output(self) -> None:
        copy_to_clipboard(self, get_textbox_value(self.output_text), self.status_bar)


class RSASignatureFrame(ctk.CTkFrame):
    """Рабочий экран для цифровой подписи RSA-2048 + собственный SHA-256."""

    def __init__(self, parent: Any) -> None:
        super().__init__(parent, fg_color=THEME["bg_main"], corner_radius=0)
        self._generating = False
        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # 0. Шапка
        hdr = make_header(
            self,
            "6. Электронная цифровая подпись (ЭЦП)",
            "S = H(M)^d mod n • Проверка: H(M) == S^e mod n • RSA-2048 + собственный SHA-256",
            lambda: open_theory_window(self, "signature"),
        )
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 12))

        # 1. Рабочая карточка
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)
        card.grid_rowconfigure(4, weight=1)
        card.grid_rowconfigure(8, weight=1)

        # Генерация ключей
        ktop = ctk.CTkFrame(card, fg_color="transparent")
        ktop.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        ktop.grid_columnconfigure(1, weight=1)

        self.gen_btn = create_button(
            ktop,
            text="Сгенерировать RSA-2048",
            variant="primary",
            command=self._start_keygen,
            width=188,
        )
        self.gen_btn.grid(row=0, column=0, sticky="w")
        self.key_info_var = tk.StringVar(value="Ключи ещё не сгенерированы")
        create_label(
            ktop, text="", textvariable=self.key_info_var, style="muted", muted=True
        ).grid(row=0, column=1, sticky="e")

        # Две колонки n и d
        cols = ctk.CTkFrame(card, fg_color="transparent")
        cols.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 10))
        cols.grid_columnconfigure(0, weight=1, uniform="sig_keys")
        cols.grid_columnconfigure(1, weight=1, uniform="sig_keys")
        cols.grid_rowconfigure(0, weight=1)

        c1 = ctk.CTkFrame(cols, fg_color="transparent")
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        c1.grid_columnconfigure(0, weight=1)
        c1.grid_rowconfigure(1, weight=1)
        create_label(
            c1, text="Открытый модуль n (HEX):", style="muted", muted=True
        ).grid(row=0, column=0, sticky="w", pady=(0, 3))
        self.n_text = create_textbox(c1, mono=True, height=46)
        self.n_text.grid(row=1, column=0, sticky="nsew")

        c2 = ctk.CTkFrame(cols, fg_color="transparent")
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        c2.grid_columnconfigure(0, weight=1)
        c2.grid_rowconfigure(1, weight=1)
        create_label(
            c2, text="Закрытая экспонента d (HEX):", style="muted", muted=True
        ).grid(row=0, column=0, sticky="w", pady=(0, 3))
        self.d_text = create_textbox(c2, mono=True, height=46)
        self.d_text.grid(row=1, column=0, sticky="nsew")

        # Разделитель 1 px
        ctk.CTkFrame(card, fg_color=THEME["border"], height=1).grid(
            row=2, column=0, sticky="ew", padx=14, pady=(0, 6)
        )

        # Сообщение
        create_label(
            card,
            text="Документ (измените хотя бы 1 символ после подписи для проверки целостности):",
            style="muted",
            muted=True,
        ).grid(row=3, column=0, sticky="w", padx=14, pady=(0, 3))
        self.msg_text = create_textbox(card, mono=True, height=50)
        self.msg_text.grid(row=4, column=0, sticky="nsew", padx=14)
        self.msg_text.insert(
            "1.0",
            "Договор №42 от 26.11.2026: перевести 100 000 тенге на расчётный счёт.",
        )

        # Кнопки действий
        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=5, column=0, sticky="ew", padx=14, pady=8)
        actions.grid_columnconfigure(2, weight=1)

        create_button(
            actions,
            text="Подписать (ключом d)",
            variant="primary",
            command=self._sign,
            width=176,
        ).grid(row=0, column=0, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Проверить подпись (ключом e)",
            variant="secondary",
            command=self._verify,
            width=216,
        ).grid(row=0, column=1, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Копировать подпись",
            variant="secondary",
            command=self._copy_sig,
            width=158,
        ).grid(row=0, column=3, sticky="e")

        # Хеш сообщения
        h_row = ctk.CTkFrame(card, fg_color="transparent")
        h_row.grid(row=6, column=0, sticky="ew", padx=14, pady=(0, 6))
        h_row.grid_columnconfigure(1, weight=1)
        create_label(h_row, text="SHA-256(M):", style="muted", muted=True).grid(
            row=0, column=0, sticky="w", padx=(0, 8)
        )
        self.hash_var = tk.StringVar(value="")
        create_entry(
            h_row, textvariable=self.hash_var, state="readonly", mono=True
        ).grid(row=0, column=1, sticky="ew")

        # Подпись S
        create_label(
            card,
            text="Цифровая подпись S (2048 бит / 512 HEX):",
            style="muted",
            muted=True,
        ).grid(row=7, column=0, sticky="w", padx=14, pady=(0, 3))
        self.sig_text = create_textbox(card, mono=True, height=52)
        self.sig_text.grid(row=8, column=0, sticky="nsew", padx=14, pady=(0, 10))

        # Статусная панель
        self.status_bar = StatusBar(
            card,
            idle_text="Сгенерируйте ключи RSA-2048, подпишите документ и проверьте подпись.",
        )
        self.status_bar.grid(row=9, column=0, sticky="ew", padx=14, pady=(0, 12))

    def _start_keygen(self) -> None:
        if self._generating:
            return
        self._generating = True
        self.gen_btn.configure(state="disabled")
        self.key_info_var.set("Генерация RSA-2048...")
        self.status_bar.set_idle(
            "Выполняется генерация ключевой пары RSA-2048 в фоновом потоке..."
        )

        def worker() -> None:
            t0 = time.perf_counter()
            kp = generate_rsa_keypair(2048)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.after(0, lambda: self._on_keygen_done(kp, elapsed_ms))

        threading.Thread(target=worker, daemon=True).start()

    def _on_keygen_done(self, kp: Any, elapsed_ms: float) -> None:
        self._generating = False
        self.gen_btn.configure(state="normal")
        set_textbox_value(self.n_text, format(kp.n, "X"))
        set_textbox_value(self.d_text, format(kp.d, "X"))
        self.key_info_var.set(f"RSA-2048 готов ({elapsed_ms / 1000:.2f} сек)")
        self.status_bar.set_success(
            "Ключи RSA-2048 сгенерированы", elapsed_ms=elapsed_ms
        )

    def _sign(self) -> None:
        try:
            n = _parse_int_hex(get_textbox_value(self.n_text), "модуля n")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.n_text)
            return
        try:
            d = _parse_int_hex(get_textbox_value(self.d_text), "закрытого ключа d")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.d_text)
            return

        raw_msg = get_textbox_value(self.msg_text)
        if not raw_msg:
            self.status_bar.set_warning("Документ пустой — введите текст для подписания.")
            return

        try:
            t0 = time.perf_counter()
            msg = raw_msg.encode("utf-8")
            sig_bytes, h_hex = sign_message(msg, (n, d))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.hash_var.set(h_hex)
            set_textbox_value(self.sig_text, sig_bytes.hex().upper())
            self.status_bar.set_success(
                f"Документ подписан ({len(sig_bytes)} байт подписи). "
                f"Проверьте подпись или измените текст для теста.",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.d_text)

    def _verify(self) -> None:
        try:
            n = _parse_int_hex(get_textbox_value(self.n_text), "модуля n")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.n_text)
            return

        raw_sig = get_textbox_value(self.sig_text)
        if not raw_sig.strip():
            self.status_bar.set_warning(
                "Поле подписи пустое — сначала подпишите документ или вставьте HEX подписи."
            )
            return
        try:
            sig_bytes = parse_hex_input(raw_sig, "подписи")
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.sig_text)
            return

        try:
            t0 = time.perf_counter()
            msg = get_textbox_value(self.msg_text).encode("utf-8")
            is_valid, exp_h, rec_h = verify_signature(
                msg, sig_bytes, (n, PUBLIC_EXPONENT)
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.hash_var.set(exp_h)
            if is_valid:
                self.status_bar.set_success(
                    "ПОДПИСЬ ВАЛИДНА — H(M) полностью совпадает с S^e mod n",
                    elapsed_ms=elapsed_ms,
                )
            else:
                self.status_bar.set_warning(
                    f"ПОДПИСЬ НЕ СОВПАДАЕТ — H(M) != S^e mod n (восстановлено: {rec_h[:32]}...)"
                )
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.sig_text)

    def _copy_sig(self) -> None:
        copy_to_clipboard(self, get_textbox_value(self.sig_text), self.status_bar)


class ECDHFrame(ctk.CTkFrame):
    """Интерактивная симуляция обмена ключами ECDH (Алиса и Боб) на secp256r1 / secp256k1."""

    def __init__(self, parent: Any) -> None:
        super().__init__(parent, fg_color=THEME["bg_main"], corner_radius=0)
        self.d_a: int | None = None
        self.q_a: tuple[int, int] | None = None
        self.d_b: int | None = None
        self.q_b: tuple[int, int] | None = None
        self.shared_key_hex = ""
        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # 0. Шапка
        hdr = make_header(
            self,
            "7. Обмен ключами Диффи — Хеллмана (ECDH)",
            "Эллиптические кривые над F_p • Double-and-Add • Секрет 256 бит + SHA-256(S.x)",
            lambda: open_theory_window(self, "ecdh"),
        )
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 12))

        # 1. Рабочая карточка
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(2, weight=1)

        # Панель управления
        ctrl = ctk.CTkFrame(card, fg_color="transparent")
        ctrl.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 10))
        ctrl.grid_columnconfigure(3, weight=1)

        create_label(ctrl, text="Кривая:", style="ui_bold").grid(
            row=0, column=0, sticky="w", padx=(0, 8)
        )
        self.curve_var = tk.StringVar(value=list(CURVES.keys())[0])
        create_combobox(
            ctrl,
            values=list(CURVES.keys()),
            variable=self.curve_var,
            command=lambda _val: self._reset_state(),
            width=206,
        ).grid(row=0, column=1, sticky="w", padx=(0, 10))

        create_button(
            ctrl,
            text="Выполнить обмен (Алиса ↔ Боб)",
            variant="primary",
            command=self._run_full_exchange,
            width=232,
        ).grid(row=0, column=2, sticky="w", padx=(0, 8))

        create_button(
            ctrl,
            text="Копировать ключ",
            variant="secondary",
            command=self._copy_shared,
            width=136,
        ).grid(row=0, column=4, sticky="e")

        # Разделитель 1 px
        ctk.CTkFrame(card, fg_color=THEME["border"], height=1).grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 12)
        )

        # Две колонки: Алиса и Боб
        cols = ctk.CTkFrame(card, fg_color="transparent")
        cols.grid(row=2, column=0, sticky="nsew", padx=14)
        cols.grid_columnconfigure(0, weight=1, uniform="ecdh")
        cols.grid_columnconfigure(1, weight=1, uniform="ecdh")
        cols.grid_rowconfigure(0, weight=1)

        # Алиса
        alice = ctk.CTkFrame(
            cols,
            fg_color=THEME["bg_main"],
            border_width=1,
            border_color=THEME["border"],
            corner_radius=6,
        )
        alice.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        alice.grid_columnconfigure(0, weight=1)
        alice.grid_rowconfigure(1, weight=1)

        a_top = ctk.CTkFrame(alice, fg_color="transparent")
        a_top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))
        a_top.grid_columnconfigure(0, weight=1)
        create_label(a_top, text="Сторона A — Алиса", style="subtitle").grid(
            row=0, column=0, sticky="w"
        )
        create_button(
            a_top,
            text="Ключи A (d_A, Q_A)",
            variant="secondary",
            command=self._gen_alice,
            width=146,
            height=30,
        ).grid(row=0, column=1, sticky="e")

        self.alice_text = create_textbox(alice, mono=True, readonly=True)
        self.alice_text.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))

        # Боб
        bob = ctk.CTkFrame(
            cols,
            fg_color=THEME["bg_main"],
            border_width=1,
            border_color=THEME["border"],
            corner_radius=6,
        )
        bob.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        bob.grid_columnconfigure(0, weight=1)
        bob.grid_rowconfigure(1, weight=1)

        b_top = ctk.CTkFrame(bob, fg_color="transparent")
        b_top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))
        b_top.grid_columnconfigure(0, weight=1)
        create_label(b_top, text="Сторона B — Боб", style="subtitle").grid(
            row=0, column=0, sticky="w"
        )
        create_button(
            b_top,
            text="Ключи B (d_B, Q_B)",
            variant="secondary",
            command=self._gen_bob,
            width=146,
            height=30,
        ).grid(row=0, column=1, sticky="e")

        self.bob_text = create_textbox(bob, mono=True, readonly=True)
        self.bob_text.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))

        # Строка вычисления общего секрета и отображения итогового ключа
        mid_row = ctk.CTkFrame(card, fg_color="transparent")
        mid_row.grid(row=3, column=0, sticky="ew", padx=14, pady=(10, 10))
        mid_row.grid_columnconfigure(2, weight=1)

        create_button(
            mid_row,
            text="Вычислить секреты S_A и S_B",
            variant="secondary",
            command=self._compute_both_secrets,
            width=210,
        ).grid(row=0, column=0, sticky="w", padx=(0, 10))
        create_label(mid_row, text="SHA-256(S.x):", style="muted", muted=True).grid(
            row=0, column=1, sticky="w", padx=(0, 6)
        )
        self.shared_var = tk.StringVar(value="")
        create_entry(
            mid_row, textvariable=self.shared_var, state="readonly", mono=True
        ).grid(row=0, column=2, sticky="ew")

        # Статусная панель
        self.status_bar = StatusBar(
            card,
            idle_text=f"Кривая {self.curve_var.get()} готова. Нажмите «Выполнить обмен (Алиса ↔ Боб)».",
        )
        self.status_bar.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 12))

    def _curve(self) -> Any:
        return CURVES[self.curve_var.get()]

    def _reset_state(self) -> None:
        self.d_a = self.q_a = self.d_b = self.q_b = None
        self.shared_key_hex = ""
        self.shared_var.set("")
        set_textbox_value(self.alice_text, "")
        set_textbox_value(self.bob_text, "")
        self.status_bar.set_idle(
            f"Выбрана кривая {self.curve_var.get()}. Выполните генерацию ключей."
        )

    def _render_side(
        self,
        widget: ctk.CTkTextbox,
        label: str,
        d: int | None,
        q: tuple[int, int] | None,
        s: tuple[int, int] | None = None,
        k_hex: str | None = None,
    ) -> None:
        lines: list[str] = []
        if d is not None:
            lines.append(f"Закрытый ключ d_{label} (256 бит, секрет):\n  {d:064X}\n")
        if q is not None:
            lines.append(
                f"Открытая точка Q_{label} = d_{label} · G (передаётся открыто):"
            )
            lines.append(f"  x = {q[0]:064X}")
            lines.append(f"  y = {q[1]:064X}\n")
        if s is not None:
            lines.append(f"Вычисленная общая точка S_{label}:")
            lines.append(f"  x = {s[0]:064X}")
            lines.append(f"  y = {s[1]:064X}\n")
        if k_hex is not None:
            lines.append(f"Симметричный ключ SHA-256(S_{label}.x):")
            lines.append(f"  {k_hex.upper()}")
        set_textbox_value(widget, "\n".join(lines))

    def _gen_alice(self) -> None:
        t0 = time.perf_counter()
        c = self._curve()
        self.d_a, self.q_a = generate_ecdh_keypair(c)
        self.shared_key_hex = ""
        self.shared_var.set("")
        self._render_side(self.alice_text, "A", self.d_a, self.q_a)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.status_bar.set_success(
            "Сгенерирована пара ключей Алисы (d_A, Q_A)", elapsed_ms=elapsed_ms
        )

    def _gen_bob(self) -> None:
        t0 = time.perf_counter()
        c = self._curve()
        self.d_b, self.q_b = generate_ecdh_keypair(c)
        self.shared_key_hex = ""
        self.shared_var.set("")
        self._render_side(self.bob_text, "B", self.d_b, self.q_b)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.status_bar.set_success(
            "Сгенерирована пара ключей Боба (d_B, Q_B)", elapsed_ms=elapsed_ms
        )

    def _compute_both_secrets(self) -> None:
        if (
            self.d_a is None
            or self.q_a is None
            or self.d_b is None
            or self.q_b is None
        ):
            self.status_bar.set_warning(
                "Сначала сгенерируйте ключи для обеих сторон (Алисы и Боба)."
            )
            return
        try:
            t0 = time.perf_counter()
            c = self._curve()
            s_a, k_a = compute_shared_secret(c, self.d_a, self.q_b)
            s_b, k_b = compute_shared_secret(c, self.d_b, self.q_a)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._render_side(self.alice_text, "A", self.d_a, self.q_a, s_a, k_a)
            self._render_side(self.bob_text, "B", self.d_b, self.q_b, s_b, k_b)
            if s_a == s_b and k_a == k_b:
                self.shared_key_hex = k_a.upper()
                self.shared_var.set(self.shared_key_hex)
                self.status_bar.set_success(
                    f"ОБЩИЙ СЕКРЕТ СОВПАЛ (S_A == S_B) на кривой {c.name}",
                    elapsed_ms=elapsed_ms,
                )
            else:
                self.shared_key_hex = ""
                self.shared_var.set("")
                self.status_bar.set_error("ОШИБКА: общие точки S_A и S_B не совпали!")
        except CryptoError as err:
            self.status_bar.set_error(str(err))

    def _run_full_exchange(self) -> None:
        t0 = time.perf_counter()
        c = self._curve()
        self.d_a, self.q_a = generate_ecdh_keypair(c)
        self.d_b, self.q_b = generate_ecdh_keypair(c)
        try:
            s_a, k_a = compute_shared_secret(c, self.d_a, self.q_b)
            s_b, k_b = compute_shared_secret(c, self.d_b, self.q_a)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._render_side(self.alice_text, "A", self.d_a, self.q_a, s_a, k_a)
            self._render_side(self.bob_text, "B", self.d_b, self.q_b, s_b, k_b)
            if s_a == s_b and k_a == k_b:
                self.shared_key_hex = k_a.upper()
                self.shared_var.set(self.shared_key_hex)
                self.status_bar.set_success(
                    f"ОБЩИЙ СЕКРЕТ СОВПАЛ (S_A == S_B) на кривой {c.name}",
                    elapsed_ms=elapsed_ms,
                )
            else:
                self.shared_key_hex = ""
                self.shared_var.set("")
                self.status_bar.set_error("ОШИБКА: общие точки S_A и S_B не совпали!")
        except CryptoError as err:
            self.status_bar.set_error(str(err))

    def _copy_shared(self) -> None:
        copy_to_clipboard(
            self,
            self.shared_key_hex,
            self.status_bar,
            empty_msg="Общий ключ ещё не вычислен.",
        )
