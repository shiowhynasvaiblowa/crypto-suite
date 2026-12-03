"""Централизованная система стилизации, шрифтов и UI-компонентов для CryptoSuite."""

import ctypes
import tkinter as tk
from typing import Any, Callable

import customtkinter as ctk

# Единый словарь палитры: ("light_hex", "dark_hex")
THEME: dict[str, tuple[str, str]] = {
    "bg_main": ("#F7F7F5", "#121316"),
    "bg_card": ("#FFFFFF", "#1A1C20"),
    "bg_input": ("#FBFBFA", "#15171A"),
    "border": ("#E2E2E0", "#2A2D34"),
    "border_input": ("#D8D8D6", "#32363F"),
    "text_primary": ("#1F1F1F", "#E4E6EB"),
    "text_muted": ("#6B6B6B", "#8B929E"),
    "nav_active_bg": ("#EFEFED", "#25282E"),
    "nav_hover_bg": ("#F5F5F3", "#1F2228"),
    "btn_sec_bg": ("#FFFFFF", "#1A1C20"),
    "btn_sec_hover": ("#EFEFED", "#25282E"),
    "btn_sec_border": ("#D8D8D6", "#353942"),
    "btn_pri_bg": ("#2F3437", "#2E333D"),
    "btn_pri_hover": ("#1F2326", "#3B414D"),
    "btn_pri_text": ("#FFFFFF", "#E4E6EB"),
    "status_ok_bg": ("#EDF7F1", "#16261E"),
    "status_ok_border": ("#B7DFC7", "#234233"),
    "status_ok_text": ("#1E6B43", "#6EE7A8"),
    "status_err_bg": ("#FDF2F2", "#29181A"),
    "status_err_border": ("#F1C4C4", "#4A2529"),
    "status_err_text": ("#B42318", "#FCA5A5"),
    "status_warn_bg": ("#FEF8EC", "#282115"),
    "status_warn_border": ("#F3DCAD", "#473920"),
    "status_warn_text": ("#9A6700", "#FCD34D"),
}

_FONT_CACHE: dict[str, ctk.CTkFont] | None = None
_FONT_ROOT: tk.Misc | None = None


def enable_high_dpi() -> None:
    """Включает Windows High-DPI Awareness строго до создания ctk.CTk()."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def get_fonts() -> dict[str, ctk.CTkFont]:
    """Ленивая инициализация и кэширование шрифтов после создания корневого окна."""
    global _FONT_CACHE, _FONT_ROOT
    current_root = tk._default_root
    if current_root is None:
        raise RuntimeError("get_fonts() должен вызываться после создания корневого окна ctk.CTk().")
    if _FONT_CACHE is None or _FONT_ROOT is not current_root:
        _FONT_ROOT = current_root
        _FONT_CACHE = {
            "title": ctk.CTkFont(family="Segoe UI", size=17, weight="bold"),
            "subtitle": ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            "ui": ctk.CTkFont(family="Segoe UI", size=13, weight="normal"),
            "ui_bold": ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            "muted": ctk.CTkFont(family="Segoe UI", size=12, weight="normal"),
            "category": ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            "mono": ctk.CTkFont(family="Consolas", size=13, weight="normal"),
        }
    return _FONT_CACHE


def create_card(master: Any, **kwargs: Any) -> ctk.CTkFrame:
    """Создаёт строгую карточку с фоном bg_card и тонкой рамкой 1 px."""
    opts: dict[str, Any] = {
        "fg_color": THEME["bg_card"],
        "border_width": 1,
        "border_color": THEME["border"],
        "corner_radius": 6,
    }
    opts.update(kwargs)
    return ctk.CTkFrame(master, **opts)


def create_button(
    master: Any,
    text: str,
    command: Callable[[], None] | None = None,
    variant: str = "secondary",
    **kwargs: Any,
) -> ctk.CTkButton:
    """Создаёт кнопку в стиле primary или secondary с рамкой 1 px."""
    fonts = get_fonts()
    if variant == "primary":
        opts: dict[str, Any] = {
            "fg_color": THEME["btn_pri_bg"],
            "hover_color": THEME["btn_pri_hover"],
            "text_color": THEME["btn_pri_text"],
            "text_color_disabled": THEME["text_muted"],
            "border_color": ("#2F3437", "#353942"),
            "border_width": 1,
            "corner_radius": 4,
            "height": 34,
            "font": fonts["ui_bold"],
        }
    else:
        opts = {
            "fg_color": THEME["btn_sec_bg"],
            "hover_color": THEME["btn_sec_hover"],
            "text_color": THEME["text_primary"],
            "text_color_disabled": THEME["text_muted"],
            "border_color": THEME["btn_sec_border"],
            "border_width": 1,
            "corner_radius": 4,
            "height": 34,
            "font": fonts["ui"],
        }
    opts.update(kwargs)
    return ctk.CTkButton(master, text=text, command=command, **opts)


def create_entry(
    master: Any,
    placeholder: str = "",
    mono: bool = True,
    **kwargs: Any,
) -> ctk.CTkEntry:
    """Создаёт однострочное поле ввода с тонкой рамкой 1 px."""
    fonts = get_fonts()
    opts: dict[str, Any] = {
        "fg_color": THEME["bg_input"],
        "border_color": THEME["border_input"],
        "border_width": 1,
        "corner_radius": 4,
        "height": 34,
        "text_color": THEME["text_primary"],
        "placeholder_text_color": THEME["text_muted"],
        "font": fonts["mono"] if mono else fonts["ui"],
    }
    if placeholder and "textvariable" not in kwargs:
        opts["placeholder_text"] = placeholder
    opts.update(kwargs)
    return ctk.CTkEntry(master, **opts)


def create_textbox(
    master: Any,
    mono: bool = True,
    readonly: bool = False,
    **kwargs: Any,
) -> ctk.CTkTextbox:
    """Создаёт многострочное текстовое поле с тонкой рамкой 1 px."""
    fonts = get_fonts()
    opts: dict[str, Any] = {
        "fg_color": THEME["bg_input"],
        "border_color": THEME["border_input"],
        "border_width": 1,
        "corner_radius": 4,
        "wrap": "word",
        "text_color": THEME["text_primary"],
        "scrollbar_button_color": THEME["border_input"],
        "scrollbar_button_hover_color": THEME["text_muted"],
        "font": fonts["mono"] if mono else fonts["ui"],
    }
    opts.update(kwargs)
    tb = ctk.CTkTextbox(master, **opts)
    if readonly:
        tb.configure(state="disabled")
    return tb


def create_label(
    master: Any,
    text: str,
    style: str = "ui",
    muted: bool = False,
    **kwargs: Any,
) -> ctk.CTkLabel:
    """Создаёт текстовую метку с нужным шрифтом и цветом палитры."""
    fonts = get_fonts()
    opts: dict[str, Any] = {
        "font": fonts.get(style, fonts["ui"]),
        "text_color": THEME["text_muted"] if muted else THEME["text_primary"],
    }
    opts.update(kwargs)
    return ctk.CTkLabel(master, text=text, **opts)


def create_combobox(
    master: Any,
    values: list[str],
    variable: tk.Variable | None = None,
    command: Callable[[str], None] | None = None,
    **kwargs: Any,
) -> ctk.CTkComboBox:
    """Создаёт выпадающий список без стандартного синего акцента."""
    fonts = get_fonts()
    opts: dict[str, Any] = {
        "state": "readonly",
        "fg_color": THEME["bg_input"],
        "border_color": THEME["border_input"],
        "border_width": 1,
        "button_color": THEME["nav_active_bg"],
        "button_hover_color": THEME["border"],
        "dropdown_fg_color": THEME["bg_card"],
        "dropdown_hover_color": THEME["nav_active_bg"],
        "dropdown_text_color": THEME["text_primary"],
        "text_color": THEME["text_primary"],
        "corner_radius": 4,
        "height": 34,
        "font": fonts["ui"],
        "dropdown_font": fonts["ui"],
    }
    if variable is not None:
        opts["variable"] = variable
    if command is not None:
        opts["command"] = command
    opts.update(kwargs)
    return ctk.CTkComboBox(master, values=values, **opts)


def create_radiobutton(
    master: Any,
    text: str,
    variable: tk.Variable,
    value: Any,
    **kwargs: Any,
) -> ctk.CTkRadioButton:
    """Создаёт переключатель без стандартной синей подсветки."""
    fonts = get_fonts()
    opts: dict[str, Any] = {
        "fg_color": THEME["btn_pri_bg"],
        "hover_color": THEME["btn_pri_hover"],
        "border_color": THEME["border_input"],
        "text_color": THEME["text_primary"],
        "radiobutton_width": 16,
        "radiobutton_height": 16,
        "border_width_unchecked": 2,
        "border_width_checked": 5,
        "font": fonts["ui"],
    }
    opts.update(kwargs)
    return ctk.CTkRadioButton(master, text=text, variable=variable, value=value, **opts)


def make_header(
    master: Any,
    title: str,
    subtitle: str,
    theory_cmd: Callable[[], None],
) -> ctk.CTkFrame:
    """Создаёт шапку рабочего экрана с заголовком и кнопкой «Теория и стандарты»."""
    hdr = ctk.CTkFrame(master, fg_color="transparent")
    hdr.grid_columnconfigure(0, weight=1)
    hdr.grid_columnconfigure(1, weight=0)

    create_label(hdr, text=title, style="title", anchor="w").grid(
        row=0, column=0, sticky="w"
    )
    sub_lbl = create_label(
        hdr,
        text=subtitle,
        style="muted",
        muted=True,
        anchor="w",
        justify="left",
        wraplength=480,
    )
    sub_lbl.grid(row=1, column=0, sticky="w", pady=(2, 0))
    create_button(
        hdr,
        text="Теория и стандарты",
        command=theory_cmd,
        variant="secondary",
        width=165,
    ).grid(row=0, column=1, rowspan=2, sticky="ne", padx=(12, 0))
    return hdr


def set_textbox_value(widget: ctk.CTkTextbox, value: str) -> None:
    """Безопасно обновляет содержимое CTkTextbox (включая режим readonly)."""
    prev_state = str(widget.cget("state"))
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", value)
    if prev_state == "disabled":
        widget.configure(state="disabled")


def get_textbox_value(widget: ctk.CTkTextbox) -> str:
    """Возвращает текст из CTkTextbox без завершающего служебного перевода строки."""
    return widget.get("1.0", "end-1c")


class StatusBar(ctk.CTkFrame):
    """Встроенная компактная статусная панель с индикатором, переносом текста и кнопкой сброса."""

    def __init__(
        self,
        master: Any,
        idle_text: str = "Готово к работе",
        **kwargs: Any,
    ) -> None:
        opts: dict[str, Any] = {
            "fg_color": THEME["bg_input"],
            "border_color": THEME["border"],
            "border_width": 1,
            "corner_radius": 4,
            "height": 36,
        }
        opts.update(kwargs)
        super().__init__(master, **opts)

        self._default_idle_text = idle_text
        self._highlighted_widget: Any = None
        self._highlighted_orig_border: Any = THEME["border_input"]
        fonts = get_fonts()

        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_columnconfigure(2, weight=0)

        self._dot = ctk.CTkLabel(
            self,
            text="●",
            font=fonts["muted"],
            text_color=THEME["text_muted"],
            width=16,
            anchor="center",
        )
        self._dot.grid(row=0, column=0, padx=(10, 6), pady=6, sticky="w")

        self._label = ctk.CTkLabel(
            self,
            text=idle_text,
            font=fonts["muted"],
            text_color=THEME["text_muted"],
            anchor="w",
            justify="left",
            wraplength=560,
        )
        self._label.grid(row=0, column=1, padx=(0, 8), pady=6, sticky="ew")

        self._clear_btn = ctk.CTkButton(
            self,
            text="✕",
            width=24,
            height=24,
            corner_radius=4,
            border_width=0,
            fg_color="transparent",
            hover_color=THEME["nav_hover_bg"],
            text_color=THEME["text_muted"],
            font=fonts["muted"],
            command=self.reset,
        )
        self._clear_btn.grid(row=0, column=2, padx=(0, 6), pady=4, sticky="e")

        self.bind("<Configure>", self._on_resize)
        self.set_idle(idle_text)

    def _on_resize(self, event: tk.Event) -> None:
        self._label.configure(wraplength=max(180, event.width - 78))

    def _clear_highlight(self) -> None:
        widget = self._highlighted_widget
        if widget is not None:
            try:
                if widget.winfo_exists():
                    widget.configure(border_color=self._highlighted_orig_border)
            except Exception:
                pass
            self._highlighted_widget = None

    def _attach_reset_on_keypress(self, widget: Any) -> None:
        if getattr(widget, "_statusbar_keypress_bound", False):
            return
        setattr(widget, "_statusbar_keypress_bound", True)

        def _on_key(_event: tk.Event) -> None:
            if self._highlighted_widget is widget:
                self._clear_highlight()

        for target in (widget, getattr(widget, "_entry", None), getattr(widget, "_textbox", None)):
            if target is not None:
                try:
                    target.bind("<KeyPress>", _on_key, add="+")
                except Exception:
                    pass

    def _apply_style(self, text: str, bg: Any, border: Any, fg: Any) -> None:
        self.configure(fg_color=bg, border_color=border)
        self._dot.configure(text_color=fg)
        self._label.configure(text=text, text_color=fg)

    def set_idle(self, text: str = "Готово к работе") -> None:
        self._clear_highlight()
        self._apply_style(text, THEME["bg_input"], THEME["border"], THEME["text_muted"])

    def set_success(self, text: str, elapsed_ms: float | None = None) -> None:
        self._clear_highlight()
        msg = f"{text} ({elapsed_ms:.1f} мс)" if elapsed_ms is not None else text
        self._apply_style(
            msg,
            THEME["status_ok_bg"],
            THEME["status_ok_border"],
            THEME["status_ok_text"],
        )

    def set_warning(self, text: str) -> None:
        self._clear_highlight()
        self._apply_style(
            text,
            THEME["status_warn_bg"],
            THEME["status_warn_border"],
            THEME["status_warn_text"],
        )

    def set_error(self, text: str, target_widget: Any = None) -> None:
        self._clear_highlight()
        self._apply_style(
            text,
            THEME["status_err_bg"],
            THEME["status_err_border"],
            THEME["status_err_text"],
        )
        if target_widget is not None:
            try:
                orig = target_widget.cget("border_color")
            except Exception:
                orig = THEME["border_input"]
            self._highlighted_orig_border = orig
            self._highlighted_widget = target_widget
            try:
                target_widget.configure(border_color=THEME["status_err_border"])
            except Exception:
                pass
            self._attach_reset_on_keypress(target_widget)

    def reset(self) -> None:
        self.set_idle(self._default_idle_text)


def copy_to_clipboard(
    widget: tk.Misc,
    text: str,
    status_bar: StatusBar | None = None,
    empty_msg: str = "Нечего копировать: поле пустое.",
) -> None:
    """Копирует строку в системный буфер обмена и обновляет StatusBar."""
    if not text:
        if status_bar is not None:
            status_bar.set_warning(empty_msg)
        return
    widget.clipboard_clear()
    widget.clipboard_append(text)
    if status_bar is not None:
        status_bar.set_success("Скопировано в буфер обмена.")


class ThemedToplevel(ctk.CTkToplevel):
    """Базовое дочернее окно с темой THEME, шрифтами и корректным фокусом в Windows."""

    def __init__(self, master: Any, **kwargs: Any) -> None:
        opts: dict[str, Any] = {"fg_color": THEME["bg_main"]}
        opts.update(kwargs)
        super().__init__(master, **opts)
        self.fonts = get_fonts()
        self.transient(master)
        self.after(50, self._bring_to_front)

    def _bring_to_front(self) -> None:
        if self.winfo_exists():
            self.lift()
            self.focus_force()
