"""Главное окно приложения CryptoSuite на базе customtkinter."""

import customtkinter as ctk

from .frames_asymmetric import ECDHFrame, RSAFrame, RSASignatureFrame
from .frames_hash import SHA256Frame
from .frames_symmetric import BlockCipherFrame, LFSRStreamFrame
from .theme import (
    THEME,
    create_button,
    create_label,
    get_fonts,
)


class CryptoSuiteApp(ctk.CTk):
    """Минималистичный криптографический стенд с поддержкой светлой и тёмной темы."""

    def __init__(self) -> None:
        super().__init__(fg_color=THEME["bg_main"])
        self.title("CryptoSuite — Криптографический стенд")
        self._configure_window_geometry()

        self.fonts = get_fonts()
        self._current_theme = ctk.get_appearance_mode().lower()
        if self._current_theme not in ("light", "dark"):
            self._current_theme = "light"

        self.frames: dict[str, ctk.CTkFrame] = {}
        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        self._active_key: str | None = None

        self._build_layout()
        self.show_frame("spn")

    def _configure_window_geometry(self) -> None:
        sw = max(960, self.winfo_screenwidth())
        sh = max(620, self.winfo_screenheight())
        min_w = 960
        min_h = 620
        win_w = max(min_w, min(int(sw * 0.78), sw - 40))
        win_h = max(min_h, min(int(sh * 0.78), sh - 60))
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 2)
        self.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.minsize(min_w, min_h)

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)

        # Левый сайдбар фиксированной ширины 240 px
        sidebar = ctk.CTkFrame(
            self,
            width=240,
            fg_color=THEME["bg_card"],
            corner_radius=0,
        )
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)
        sidebar.grid_columnconfigure(1, weight=0)

        # Верхний бренд-блок
        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(18, 14))
        brand.grid_columnconfigure(0, weight=1)

        create_label(brand, text="CryptoSuite", style="title", anchor="w").grid(
            row=0, column=0, sticky="w"
        )
        create_label(
            brand,
            text="Криптографический стенд",
            style="muted",
            muted=True,
            anchor="w",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        ctk.CTkFrame(sidebar, fg_color=THEME["border"], height=1, corner_radius=0).grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 10)
        )

        # Группы навигации по 7 алгоритмам
        nav_groups: list[tuple[str, list[tuple[str, str]]]] = [
            (
                "Симметричное шифрование",
                [
                    ("spn", "1. Блочный шифр SPN"),
                    ("feistel", "2. Сеть Фейстеля (Feistel)"),
                    ("lfsr", "3. Потоковый шифр A5/1"),
                ],
            ),
            (
                "Хеширование",
                [
                    ("sha256", "4. Хеш-функция SHA-256"),
                ],
            ),
            (
                "Асимметричная криптография",
                [
                    ("rsa", "5. Шифрование RSA"),
                    ("signature", "6. Электронная подпись (ЭЦП)"),
                    ("ecdh", "7. Обмен ключами ECDH"),
                ],
            ),
        ]

        nav_container = ctk.CTkFrame(sidebar, fg_color="transparent")
        nav_container.grid(row=2, column=0, sticky="new", padx=10)
        nav_container.grid_columnconfigure(0, weight=1)

        row_idx = 0
        for group_idx, (category, items) in enumerate(nav_groups):
            top_pad = 4 if group_idx == 0 else 12
            create_label(
                nav_container,
                text=category,
                style="category",
                muted=True,
                anchor="w",
            ).grid(row=row_idx, column=0, sticky="ew", padx=8, pady=(top_pad, 4))
            row_idx += 1

            for key, label in items:
                btn = ctk.CTkButton(
                    nav_container,
                    text=label,
                    anchor="w",
                    corner_radius=4,
                    height=34,
                    border_width=0,
                    fg_color="transparent",
                    hover_color=THEME["nav_hover_bg"],
                    text_color=THEME["text_muted"],
                    font=self.fonts["ui"],
                    command=lambda k=key: self.show_frame(k),
                )
                btn.grid(row=row_idx, column=0, sticky="ew", pady=1)
                self.nav_buttons[key] = btn
                row_idx += 1

        # Пустая растягиваемая строка для прижатия переключателя темы к низу
        sidebar.grid_rowconfigure(3, weight=1)

        # Нижний блок сайдбара: разделитель и переключатель темы
        ctk.CTkFrame(sidebar, fg_color=THEME["border"], height=1, corner_radius=0).grid(
            row=4, column=0, sticky="ew", padx=14, pady=(8, 12)
        )

        self.theme_btn = create_button(
            sidebar,
            text=self._theme_button_text(),
            variant="secondary",
            command=self._toggle_theme,
        )
        self.theme_btn.grid(row=5, column=0, sticky="ew", padx=14, pady=(0, 14))

        # Вертикальная разделительная граница сайдбара толщиной 1 px
        ctk.CTkFrame(
            sidebar,
            width=1,
            fg_color=THEME["border"],
            corner_radius=0,
        ).grid(row=0, column=1, rowspan=6, sticky="ns")

        # Все 7 рабочих экранов создаются один раз и укладываются в (row=0, column=1)
        self.frames["spn"] = BlockCipherFrame(
            self,
            "spn",
            "1. Блочный шифр SPN",
            "Блок 64 бита • AES S-Box (FIPS 197) • P-Box 8×8 • HMAC-SHA256 ключи • ISO/IEC 7816-4",
        )
        self.frames["feistel"] = BlockCipherFrame(
            self,
            "feistel",
            "2. Сеть Фейстеля (Feistel)",
            "Блок 64 бита (32+32) • F(R,K): XOR → AES S-Box → ROL11 (ГОСТ) • ISO/IEC 7816-4",
        )
        self.frames["lfsr"] = LFSRStreamFrame(self)
        self.frames["sha256"] = SHA256Frame(self)
        self.frames["rsa"] = RSAFrame(self)
        self.frames["signature"] = RSASignatureFrame(self)
        self.frames["ecdh"] = ECDHFrame(self)

        for frame in self.frames.values():
            frame.grid(row=0, column=1, sticky="nsew")

    def _theme_button_text(self) -> str:
        if self._current_theme == "light":
            return "☾ Тёмная тема"
        return "☀ Светлая тема"

    def _toggle_theme(self) -> None:
        self._current_theme = "dark" if self._current_theme == "light" else "light"
        ctk.set_appearance_mode(self._current_theme)
        self.theme_btn.configure(text=self._theme_button_text())

    def show_frame(self, key: str) -> None:
        if key not in self.frames:
            return
        self._active_key = key

        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(
                    fg_color=THEME["nav_active_bg"],
                    hover_color=THEME["nav_active_bg"],
                    text_color=THEME["text_primary"],
                    font=self.fonts["ui_bold"],
                    border_width=1,
                    border_color=THEME["border"],
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    hover_color=THEME["nav_hover_bg"],
                    text_color=THEME["text_muted"],
                    font=self.fonts["ui"],
                    border_width=0,
                )

        self.frames[key].tkraise()
