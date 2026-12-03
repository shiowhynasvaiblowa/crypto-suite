"""Точка входа в настольное приложение CryptoSuite."""

import customtkinter as ctk

from ui.theme import enable_high_dpi


def main() -> None:
    enable_high_dpi()
    ctk.set_widget_scaling(1.0)
    ctk.set_appearance_mode("light")

    from ui.app import CryptoSuiteApp

    app = CryptoSuiteApp()
    app.mainloop()


if __name__ == "__main__":
    main()
