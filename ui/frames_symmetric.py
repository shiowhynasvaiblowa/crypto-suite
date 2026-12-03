"""Рабочие экраны для симметричных шифров: SPN, Сеть Фейстеля, Поточный LFSR (A5/1)."""

import time
import tkinter as tk
from typing import Any

import customtkinter as ctk

from crypto.common import CryptoError, derive_master_key, generate_random_hex, parse_hex_input
from crypto.feistel import decrypt_feistel, encrypt_feistel
from crypto.lfsr_stream import decrypt_stream, encrypt_stream
from crypto.spn import decrypt_spn, encrypt_spn

from .theme import (
    StatusBar,
    THEME,
    copy_to_clipboard,
    create_button,
    create_card,
    create_combobox,
    create_entry,
    create_label,
    create_radiobutton,
    create_textbox,
    get_textbox_value,
    make_header,
    set_textbox_value,
)
from .theory_window import open_theory_window


class BlockCipherFrame(ctk.CTkFrame):
    """Универсальный экран для блочных шифров SPN и Сеть Фейстеля."""

    def __init__(self, parent: Any, algo_key: str, title: str, subtitle: str) -> None:
        super().__init__(parent, fg_color=THEME["bg_main"], corner_radius=0)
        self.algo_key = algo_key
        self._build_ui(title, subtitle)

    def _build_ui(self, title: str, subtitle: str) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # 0. Шапка экрана
        hdr = make_header(
            self,
            title,
            subtitle,
            lambda: open_theory_window(self, self.algo_key),
        )
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 12))

        # 1. Основная рабочая карточка
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(4, weight=1)
        card.grid_rowconfigure(7, weight=1)

        # Строка параметров 1: формат ключа
        row1 = ctk.CTkFrame(card, fg_color="transparent")
        row1.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 6))
        row1.grid_columnconfigure(9, weight=1)

        create_label(row1, text="Ключ:", style="ui_bold").grid(
            row=0, column=0, sticky="w", padx=(0, 6)
        )
        self.key_mode_var = tk.StringVar(value="password")
        create_radiobutton(
            row1,
            text="Пароль (PBKDF2)",
            variable=self.key_mode_var,
            value="password",
            width=20,
        ).grid(row=0, column=1, sticky="w", padx=(0, 8))
        create_radiobutton(
            row1,
            text="HEX-ключ",
            variable=self.key_mode_var,
            value="hex",
            width=20,
        ).grid(row=0, column=2, sticky="w", padx=(0, 12))

        create_label(row1, text="Биты:", muted=True).grid(
            row=0, column=3, sticky="w", padx=(0, 4)
        )
        self.key_bits_var = tk.StringVar(value="128")
        create_combobox(
            row1,
            values=["64", "128", "256", "512"],
            variable=self.key_bits_var,
            width=68,
        ).grid(row=0, column=4, sticky="w", padx=(0, 10))

        create_label(row1, text="Режим:", muted=True).grid(
            row=0, column=5, sticky="w", padx=(0, 4)
        )
        self.mode_var = tk.StringVar(value="CBC")
        create_combobox(
            row1,
            values=["CBC", "ECB (ESB)"],
            variable=self.mode_var,
            width=96,
        ).grid(row=0, column=6, sticky="w", padx=(0, 10))

        create_label(row1, text="Раунды (≥8):", muted=True).grid(
            row=0, column=7, sticky="w", padx=(0, 4)
        )
        self.rounds_entry = create_entry(row1, mono=True, width=48)
        self.rounds_entry.insert(0, "16")
        self.rounds_entry.grid(row=0, column=8, sticky="w")

        # Строка параметров 2: поле ключа и генерация
        row2 = ctk.CTkFrame(card, fg_color="transparent")
        row2.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        row2.grid_columnconfigure(1, weight=1)

        create_label(row2, text="Значение ключа:", muted=True).grid(
            row=0, column=0, sticky="w", padx=(0, 10)
        )
        self.key_entry = create_entry(
            row2, placeholder="Введите пароль или HEX-ключ", mono=True
        )
        self.key_entry.insert(0, "MyStrongCryptoPassword2026")
        self.key_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))

        create_button(
            row2,
            text="Сгенерировать HEX",
            variant="secondary",
            command=self._gen_key,
            width=156,
        ).grid(row=0, column=2, sticky="e")

        # Разделитель 1 px
        ctk.CTkFrame(card, fg_color=THEME["border"], height=1).grid(
            row=2, column=0, sticky="ew", padx=14, pady=(0, 8)
        )

        # Ввод данных
        create_label(
            card,
            text="Входные данные (UTF-8 для зашифрования / HEX для расшифрования):",
            style="muted",
            muted=True,
        ).grid(row=3, column=0, sticky="w", padx=14, pady=(0, 4))
        self.input_text = create_textbox(card, mono=True, height=64)
        self.input_text.grid(row=4, column=0, sticky="nsew", padx=14)
        self.input_text.insert("1.0", "Секретное сообщение для проверки блочного шифра!")

        # Кнопки действий
        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=5, column=0, sticky="ew", padx=14, pady=8)
        actions.grid_columnconfigure(3, weight=1)

        create_button(
            actions,
            text="Зашифровать",
            variant="primary",
            command=self._encrypt,
            width=130,
        ).grid(row=0, column=0, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Расшифровать (HEX)",
            variant="secondary",
            command=self._decrypt,
            width=164,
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

        # Вывод данных
        create_label(
            card,
            text="Результат (HEX при зашифровании / расшифрованный текст UTF-8 при расшифровании):",
            style="muted",
            muted=True,
        ).grid(row=6, column=0, sticky="w", padx=14, pady=(0, 4))
        self.output_text = create_textbox(card, mono=True, readonly=True, height=64)
        self.output_text.grid(row=7, column=0, sticky="nsew", padx=14, pady=(0, 10))

        # Встроенная статусная панель
        self.status_bar = StatusBar(
            card,
            idle_text="Готово к работе. Паддинг: ISO/IEC 7816-4, блок: 64 бита.",
        )
        self.status_bar.grid(row=8, column=0, sticky="ew", padx=14, pady=(0, 12))

    def _gen_key(self) -> None:
        bits = int(self.key_bits_var.get())
        self.key_mode_var.set("hex")
        self.key_entry.delete(0, "end")
        self.key_entry.insert(0, generate_random_hex(bits))
        self.status_bar.set_success(
            f"Сгенерирован криптостойкий {bits}-битный ключ (HEX)."
        )

    def _get_params(self) -> tuple[bytes, str, int]:
        bits = int(self.key_bits_var.get())
        rounds_raw = self.rounds_entry.get().strip()
        try:
            rounds = int(rounds_raw)
        except ValueError as exc:
            self.status_bar.set_error(
                "Число раундов должно быть целым числом >= 8.",
                target_widget=self.rounds_entry,
            )
            raise CryptoError("Число раундов должно быть целым числом >= 8.") from exc
        if rounds < 8:
            self.status_bar.set_error(
                "Число раундов должно быть не менее 8.",
                target_widget=self.rounds_entry,
            )
            raise CryptoError("Число раундов должно быть не менее 8.")

        try:
            master_key = derive_master_key(
                self.key_entry.get(), bits, self.key_mode_var.get()
            )
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.key_entry)
            raise

        mode = "ECB" if self.mode_var.get().startswith("ECB") else "CBC"
        return master_key, mode, rounds

    def _encrypt(self) -> None:
        raw_input = get_textbox_value(self.input_text)
        if not raw_input:
            self.status_bar.set_warning("Введите открытый текст для зашифрования.")
            return
        try:
            t0 = time.perf_counter()
            master_key, mode, rounds = self._get_params()
            plaintext = raw_input.encode("utf-8")
            if self.algo_key == "spn":
                ct, iv = encrypt_spn(plaintext, master_key, mode=mode, rounds=rounds)
            else:
                ct, iv = encrypt_feistel(plaintext, master_key, mode=mode, rounds=rounds)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            set_textbox_value(self.output_text, ct.hex().upper())
            iv_info = f" | IV: {iv.hex().upper()}" if iv else ""
            self.status_bar.set_success(
                f"Зашифровано ({mode}, {rounds} раундов, ключ {len(master_key) * 8} бит, "
                f"{len(ct)} байт){iv_info}",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError:
            pass
        except Exception as err:
            self.status_bar.set_error(f"Ошибка шифрования: {err}")

    def _decrypt(self) -> None:
        raw_input = get_textbox_value(self.input_text)
        if not raw_input.strip():
            self.status_bar.set_warning("Введите шифротекст (HEX) для расшифрования.")
            return
        try:
            t0 = time.perf_counter()
            master_key, mode, rounds = self._get_params()
            try:
                raw_ct = parse_hex_input(raw_input, "шифротекста")
            except CryptoError as err:
                self.status_bar.set_error(str(err), target_widget=self.input_text)
                return

            try:
                if self.algo_key == "spn":
                    pt = decrypt_spn(raw_ct, master_key, mode=mode, rounds=rounds)
                else:
                    pt = decrypt_feistel(raw_ct, master_key, mode=mode, rounds=rounds)
            except CryptoError as err:
                self.status_bar.set_error(str(err), target_widget=self.input_text)
                return

            try:
                decoded = pt.decode("utf-8")
            except UnicodeDecodeError:
                self.status_bar.set_error(
                    "Данные расшифрованы, но не являются корректным текстом UTF-8. "
                    "Проверьте ключ, режим и число раундов.",
                    target_widget=self.key_entry,
                )
                return

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            set_textbox_value(self.output_text, decoded)
            self.status_bar.set_success(
                f"Расшифровано ({mode}, {rounds} раундов, {len(pt)} байт)",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError:
            pass
        except Exception as err:
            self.status_bar.set_error(f"Ошибка расшифрования: {err}")

    def _swap_io(self) -> None:
        out_val = get_textbox_value(self.output_text)
        if not out_val:
            self.status_bar.set_warning("Поле результата пустое — нечего переносить во ввод.")
            return
        set_textbox_value(self.input_text, out_val)
        self.status_bar.set_idle("Содержимое результата перенесено в поле ввода.")

    def _copy_output(self) -> None:
        copy_to_clipboard(self, get_textbox_value(self.output_text), self.status_bar)


class LFSRStreamFrame(ctk.CTkFrame):
    """Рабочий экран для поточного шифра на базе 3 LFSR (GSM A5/1)."""

    def __init__(self, parent: Any) -> None:
        super().__init__(parent, fg_color=THEME["bg_main"], corner_radius=0)
        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # 0. Шапка
        hdr = make_header(
            self,
            "3. Поточный шифр A5/1 (LFSR)",
            "3 регистра (19, 22, 23 бит) • Мажоритарное тактирование • 100 холостых тактов • Ключ 128 бит",
            lambda: open_theory_window(self, "lfsr"),
        )
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 12))

        # 1. Основная карточка
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(4, weight=2)
        card.grid_rowconfigure(7, weight=2)
        card.grid_rowconfigure(9, weight=1)

        # Параметры ключа
        row1 = ctk.CTkFrame(card, fg_color="transparent")
        row1.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 6))
        create_label(row1, text="Формат ключа (128 бит):", style="ui_bold").grid(
            row=0, column=0, sticky="w", padx=(0, 10)
        )
        self.key_mode_var = tk.StringVar(value="password")
        create_radiobutton(
            row1, text="Пароль (PBKDF2)", variable=self.key_mode_var, value="password", width=20
        ).grid(row=0, column=1, sticky="w", padx=(0, 10))
        create_radiobutton(
            row1, text="HEX (32 символа)", variable=self.key_mode_var, value="hex", width=20
        ).grid(row=0, column=2, sticky="w")

        row2 = ctk.CTkFrame(card, fg_color="transparent")
        row2.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        row2.grid_columnconfigure(1, weight=1)
        create_label(row2, text="Ключ (128 бит):", muted=True).grid(
            row=0, column=0, sticky="w", padx=(0, 10)
        )
        self.key_entry = create_entry(
            row2, placeholder="Пароль или 32 HEX-символа", mono=True
        )
        self.key_entry.insert(0, "GSM-A51-StreamKey-2026")
        self.key_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        create_button(
            row2,
            text="Сгенерировать 128-бит HEX",
            variant="secondary",
            command=self._gen_key,
            width=192,
        ).grid(row=0, column=2, sticky="e")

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
        self.input_text = create_textbox(card, mono=True, height=58)
        self.input_text.grid(row=4, column=0, sticky="nsew", padx=14)
        self.input_text.insert(
            "1.0", "Тест поточного шифрования A5/1 с неравномерным тактированием!"
        )

        # Действия
        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=5, column=0, sticky="ew", padx=14, pady=8)
        actions.grid_columnconfigure(3, weight=1)

        create_button(
            actions,
            text="Зашифровать поток",
            variant="primary",
            command=self._encrypt,
            width=162,
        ).grid(row=0, column=0, sticky="w", padx=(0, 8))
        create_button(
            actions,
            text="Расшифровать (HEX)",
            variant="secondary",
            command=self._decrypt,
            width=164,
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
        self.output_text = create_textbox(card, mono=True, readonly=True, height=58)
        self.output_text.grid(row=7, column=0, sticky="nsew", padx=14)

        # Гамма
        create_label(
            card,
            text="Сгенерированная гамма (Keystream HEX):",
            style="muted",
            muted=True,
        ).grid(row=8, column=0, sticky="w", padx=14, pady=(6, 4))
        self.ks_text = create_textbox(card, mono=True, readonly=True, height=48)
        self.ks_text.grid(row=9, column=0, sticky="nsew", padx=14, pady=(0, 10))

        # Статусная панель
        self.status_bar = StatusBar(
            card,
            idle_text="Готово к работе. Паддинг не требуется (поточное гаммирование XOR).",
        )
        self.status_bar.grid(row=10, column=0, sticky="ew", padx=14, pady=(0, 12))

    def _gen_key(self) -> None:
        self.key_mode_var.set("hex")
        self.key_entry.delete(0, "end")
        self.key_entry.insert(0, generate_random_hex(128))
        self.status_bar.set_success("Сгенерирован 128-битный ключ (HEX).")

    def _get_key(self) -> bytes:
        try:
            return derive_master_key(self.key_entry.get(), 128, self.key_mode_var.get())
        except CryptoError as err:
            self.status_bar.set_error(str(err), target_widget=self.key_entry)
            raise

    def _encrypt(self) -> None:
        raw_input = get_textbox_value(self.input_text)
        if not raw_input:
            self.status_bar.set_warning("Введите текст для поточного зашифрования.")
            return
        try:
            t0 = time.perf_counter()
            key = self._get_key()
            pt = raw_input.encode("utf-8")
            ct, ks = encrypt_stream(pt, key)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            set_textbox_value(self.output_text, ct.hex().upper())
            set_textbox_value(self.ks_text, ks.hex().upper())
            self.status_bar.set_success(
                f"Зашифровано: {len(ct)} байт (гамма {len(ks) * 8} бит)",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError:
            pass
        except Exception as err:
            self.status_bar.set_error(f"Ошибка: {err}")

    def _decrypt(self) -> None:
        raw_input = get_textbox_value(self.input_text)
        if not raw_input.strip():
            self.status_bar.set_warning("Введите шифротекст (HEX) для расшифрования.")
            return
        try:
            t0 = time.perf_counter()
            key = self._get_key()
            try:
                ct = parse_hex_input(raw_input, "шифротекста")
            except CryptoError as err:
                self.status_bar.set_error(str(err), target_widget=self.input_text)
                return

            pt, ks = decrypt_stream(ct, key)
            set_textbox_value(self.ks_text, ks.hex().upper())
            try:
                decoded = pt.decode("utf-8")
            except UnicodeDecodeError:
                self.status_bar.set_error(
                    "Результат не является корректным текстом UTF-8. Вероятно, указан неверный ключ.",
                    target_widget=self.key_entry,
                )
                return

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            set_textbox_value(self.output_text, decoded)
            self.status_bar.set_success(
                f"Расшифровано: {len(pt)} байт",
                elapsed_ms=elapsed_ms,
            )
        except CryptoError:
            pass
        except Exception as err:
            self.status_bar.set_error(f"Ошибка: {err}")

    def _swap_io(self) -> None:
        val = get_textbox_value(self.output_text)
        if not val:
            self.status_bar.set_warning("Поле результата пустое — нечего переносить во ввод.")
            return
        set_textbox_value(self.input_text, val)
        self.status_bar.set_idle("Результат перенесён в поле ввода.")

    def _copy_output(self) -> None:
        copy_to_clipboard(self, get_textbox_value(self.output_text), self.status_bar)
