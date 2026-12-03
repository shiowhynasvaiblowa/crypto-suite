"""Окно «Теория и стандарты» на базе ThemedToplevel."""

import tkinter as tk

from theory.docs import THEORY_DOCS

from .theme import (
    StatusBar,
    THEME,
    ThemedToplevel,
    copy_to_clipboard,
    create_button,
    create_card,
    create_label,
    create_textbox,
    set_textbox_value,
)

_OPEN_WINDOWS: dict[str, "TheoryWindow"] = {}


class TheoryWindow(ThemedToplevel):
    """Отдельное неблокирующее окно с теорией и стандартами по выбранному алгоритму."""

    def __init__(self, master: tk.Misc, algo_key: str) -> None:
        super().__init__(master)
        self.algo_key = algo_key
        title, body = THEORY_DOCS[algo_key]

        self.title(f"Теория и стандарты — {title}")
        self._configure_geometry()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Шапка окна
        header = self._create_header(title, body.strip())
        header.grid(row=0, column=0, sticky="ew", padx=18, pady=(16, 10))

        # Карточка с текстом теории
        card = create_card(self)
        card.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 16))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(0, weight=1)

        self.textbox = create_textbox(card, mono=True, readonly=False)
        self.textbox.grid(row=0, column=0, sticky="nsew", padx=12, pady=(12, 10))
        set_textbox_value(self.textbox, body.strip())
        self.textbox.configure(state="disabled")

        self.status_bar = StatusBar(
            card,
            idle_text="Справочный материал готов. Доступно копирование в буфер обмена.",
        )
        self.status_bar.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 12))

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_geometry(self) -> None:
        sw = max(800, self.winfo_screenwidth())
        sh = max(600, self.winfo_screenheight())
        min_w = min(640, sw - 60)
        min_h = min(440, sh - 80)
        win_w = max(min_w, min(int(sw * 0.58), sw - 60))
        win_h = max(min_h, min(int(sh * 0.68), sh - 80))
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 2)
        self.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.minsize(min_w, min_h)

    def _create_header(self, title: str, body_text: str):
        import customtkinter as ctk

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid_columnconfigure(0, weight=1)
        hdr.grid_columnconfigure(1, weight=0)

        create_label(hdr, text=title, style="title", anchor="w").grid(
            row=0, column=0, sticky="w"
        )
        create_label(
            hdr,
            text="Теоретическая справка, формулы и стандарты",
            style="muted",
            muted=True,
            anchor="w",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        btns = ctk.CTkFrame(hdr, fg_color="transparent")
        btns.grid(row=0, column=1, rowspan=2, sticky="e", padx=(12, 0))
        create_button(
            btns,
            text="Копировать теорию",
            variant="secondary",
            command=lambda: copy_to_clipboard(self, body_text, self.status_bar),
            width=150,
        ).grid(row=0, column=0, padx=(0, 8))
        create_button(
            btns,
            text="Закрыть",
            variant="secondary",
            command=self._on_close,
            width=90,
        ).grid(row=0, column=1)
        return hdr

    def _on_close(self) -> None:
        _OPEN_WINDOWS.pop(self.algo_key, None)
        if self.winfo_exists():
            self.destroy()


def open_theory_window(parent: tk.Misc, algo_key: str) -> TheoryWindow:
    """Открывает или фокусирует существующее окно «Теория и стандарты» без дубликатов."""
    existing = _OPEN_WINDOWS.get(algo_key)
    if existing is not None and existing.winfo_exists():
        existing.deiconify()
        existing.lift()
        existing.focus_force()
        return existing

    win = TheoryWindow(parent.winfo_toplevel(), algo_key)
    _OPEN_WINDOWS[algo_key] = win
    return win
