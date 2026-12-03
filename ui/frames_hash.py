"""Рабочий экран для SHA-256 (FIPS PUB 180-4) с просмотром паддинга и тестом лавинного эффекта."""

import time
import tkinter as tk
from typing import Any

import customtkinter as ctk

from crypto.common import CryptoError, parse_hex_input
from crypto.sha256_custom import avalanche_test, pad_sha256, sha256_hex

from .theme import (
    StatusBar,
    THEME,
    copy_to_clipboard,
    create_button,
    create_card,
    create_entry,
    create_label,
    create_radiobutton,
    create_textbox,
    get_textbox_value,
    make_header,
    set_textbox_value,
)
from .theory_window import open_theory_window


class SHA256Frame(ctk.CTkFrame):
    """Экран хеш-функции SHA-256, визуализации MD-strengthening и лавинного эффекта."""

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
            "4. Криптографическая хеш-функция SHA-256",
            "FIPS PUB 180-4 • Меркл — Дамгор • Дэвис — Майер (64 раунда) • Выход 256 бит",
            lambda: open_theory_window(self, "sha256"),
        )
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 12))

        # 1. Рабочая карточка
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)
        card.grid_rowconfigure(5, weight=1)
        card.grid_rowconfigure(9, weight=2)

        # Режим ввода
        mode_row = ctk.CTkFrame(card, fg_color="transparent")
        mode_row.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 4))
        create_label(mode_row, text="Сообщение:", style="ui_bold").grid(
            row=0, column=0, sticky="w", padx=(0, 12)
        )
        self.in_mode_var = tk.StringVar(value="text")
        create_radiobutton(
            mode_row, text="Текст (UTF-8)", variable=self.in_mode_var, value="text", width=20
        ).grid(row=0, column=1, sticky="w", padx=(0, 12))
        create_radiobutton(
            mode_row, text="HEX", variable=self.in_mode_var, value="hex", width=20
        ).grid(row=0, column=2, sticky="w")

        self.input_text = create_textbox(card, mono=True, height=44)
        self.input_text.grid(row=1, column=0, sticky="nsew", padx=14)
        self.input_text.insert("1.0", "abc")

        # Действия
        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.grid(row=2, column=0, sticky="ew", padx=14, pady=6)
        btn_row.grid_columnconfigure(1, weight=1)

        create_button(
            btn_row,
            text="Вычислить SHA-256",
            variant="primary",
            command=self._compute,
            width=164,
        ).grid(row=0, column=0, sticky="w")
        create_button(
            btn_row,
            text="Копировать хеш",
            variant="secondary",
            command=self._copy_hash,
            width=138,
        ).grid(row=0, column=2, sticky="e")

        # Дайджест SHA-256
        hash_row = ctk.CTkFrame(card, fg_color="transparent")
        hash_row.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 6))
        hash_row.grid_columnconfigure(0, weight=1)
        create_label(
            hash_row,
            text="Хеш SHA-256 (256 бит / 64 HEX):",
            style="muted",
            muted=True,
        ).grid(row=0, column=0, sticky="w", pady=(0, 2))
        self.hash_var = tk.StringVar(value="")
        self.hash_entry = create_entry(
            hash_row, textvariable=self.hash_var, state="readonly", mono=True
        )
        self.hash_entry.grid(row=1, column=0, sticky="ew")

        # Паддинг MD-strengthening
        create_label(
            card,
            text="Результат паддинга Меркла — Дамгора (блоки по 64 байта в HEX):",
            style="muted",
            muted=True,
        ).grid(row=4, column=0, sticky="w", padx=14, pady=(0, 2))
        self.pad_text = create_textbox(card, mono=True, readonly=True, height=48)
        self.pad_text.grid(row=5, column=0, sticky="nsew", padx=14, pady=(0, 6))

        # Разделитель 1 px
        ctk.CTkFrame(card, fg_color=THEME["border"], height=1).grid(
            row=6, column=0, sticky="ew", padx=14, pady=(0, 6)
        )

        # Тест лавинного эффекта
        av_top = ctk.CTkFrame(card, fg_color="transparent")
        av_top.grid(row=7, column=0, sticky="ew", padx=14, pady=(0, 6))
        av_top.grid_columnconfigure(0, weight=1)
        create_label(
            av_top,
            text="Тест лавинного эффекта (сравнение двух сообщений)",
            style="subtitle",
        ).grid(row=0, column=0, sticky="w")
        create_button(
            av_top,
            text="Проверить лавинный эффект",
            variant="secondary",
            command=self._run_avalanche,
            width=198,
        ).grid(row=0, column=1, sticky="e")

        cols = ctk.CTkFrame(card, fg_color="transparent")
        cols.grid(row=8, column=0, sticky="ew", padx=14, pady=(0, 6))
        cols.grid_columnconfigure(0, weight=1, uniform="av")
        cols.grid_columnconfigure(1, weight=1, uniform="av")

        c1 = ctk.CTkFrame(cols, fg_color="transparent")
        c1.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        c1.grid_columnconfigure(0, weight=1)
        create_label(c1, text="Текст A:", style="muted", muted=True).grid(
            row=0, column=0, sticky="w", pady=(0, 2)
        )
        self.av_a = create_entry(c1, mono=True)
        self.av_a.insert(0, "Криптография SHA-256 (тест 1)")
        self.av_a.grid(row=1, column=0, sticky="ew")

        c2 = ctk.CTkFrame(cols, fg_color="transparent")
        c2.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        c2.grid_columnconfigure(0, weight=1)
        create_label(
            c2,
            text="Текст B (измените хотя бы 1 символ):",
            style="muted",
            muted=True,
        ).grid(row=0, column=0, sticky="w", pady=(0, 2))
        self.av_b = create_entry(c2, mono=True)
        self.av_b.insert(0, "Криптография SHA-256 (тест 2)")
        self.av_b.grid(row=1, column=0, sticky="ew")

        self.av_out = create_textbox(card, mono=True, readonly=True, height=54)
        self.av_out.grid(row=9, column=0, sticky="nsew", padx=14, pady=(0, 8))

        # Статусная панель
        self.status_bar = StatusBar(card, idle_text="Готово к вычислению SHA-256.")
        self.status_bar.grid(row=10, column=0, sticky="ew", padx=14, pady=(0, 10))

        # Первичный расчёт для наглядности
        self._compute()

    def _compute(self) -> None:
        raw_str = get_textbox_value(self.input_text)
        try:
            t0 = time.perf_counter()
            if self.in_mode_var.get() == "hex":
                if not raw_str.strip():
                    self.status_bar.set_warning("Поле сообщения (HEX) пустое.")
                    return
                try:
                    data = parse_hex_input(raw_str, "сообщения")
                except CryptoError as err:
                    self.status_bar.set_error(str(err), target_widget=self.input_text)
                    return
            else:
                data = raw_str.encode("utf-8")

            digest = sha256_hex(data)
            self.hash_var.set(digest)

            padded = pad_sha256(data)
            blocks_lines = []
            for idx in range(0, len(padded), 64):
                blk = padded[idx : idx + 64]
                hex_pairs = " ".join(f"{b:02X}" for b in blk)
                blocks_lines.append(f"Блок #{idx // 64 + 1} (64 байта): {hex_pairs}")
            set_textbox_value(self.pad_text, "\n".join(blocks_lines))

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.status_bar.set_success(
                f"SHA-256 вычислен: {len(data)} байт ({len(data) * 8} бит) → "
                f"паддинг {len(padded)} байт ({len(padded) // 64} блок/512 бит)",
                elapsed_ms=elapsed_ms,
            )
        except Exception as err:
            self.status_bar.set_error(f"Ошибка вычисления: {err}")

    def _run_avalanche(self) -> None:
        t0 = time.perf_counter()
        raw_a = self.av_a.get()
        raw_b = self.av_b.get()
        res = avalanche_test(raw_a.encode("utf-8"), raw_b.encode("utf-8"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        report = (
            f"SHA-256(A): {res['hash1']}\n"
            f"SHA-256(B): {res['hash2']}\n"
            f"Изменилось бит: {res['diff_bits']} из {res['total_bits']} ({res['percent']:.2f}%) "
            f"[идеал лавинного эффекта ≈ 50%]"
        )
        set_textbox_value(self.av_out, report)
        if raw_a == raw_b:
            self.status_bar.set_warning(
                "Тексты A и B совпадают — различие 0/256 бит. Измените один символ."
            )
        else:
            self.status_bar.set_success(
                f"Лавинный эффект: изменилось {res['diff_bits']}/256 бит ({res['percent']:.2f}%)",
                elapsed_ms=elapsed_ms,
            )

    def _copy_hash(self) -> None:
        copy_to_clipboard(self, self.hash_var.get(), self.status_bar)
