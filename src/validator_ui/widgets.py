"""Reusable CustomTkinter UI widgets (hover tooltip '?' help badges)."""

from __future__ import annotations

import tkinter as tk
from contextlib import suppress

import customtkinter as ctk

from validator_ui import theme


class HelpBadge(ctk.CTkLabel):
    """Compact circular '?' badge that displays a floating hover tooltip."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        tooltip_text: str,
        *,
        wraplength: int = 360,
    ) -> None:
        super().__init__(
            master,
            text="?",
            width=18,
            height=18,
            corner_radius=9,
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=theme.TEXT_MUTED,
            fg_color=theme.NEUTRAL_BADGE_BG,
            cursor="hand2",
        )
        self._tooltip_text = tooltip_text
        self._wraplength = wraplength
        self._tip_window: tk.Toplevel | None = None
        self._after_id: str | None = None

        self.bind("<Enter>", self._schedule_show)
        self.bind("<Leave>", self._hide_tooltip)
        self.bind("<ButtonPress>", self._toggle_tooltip)
        self.bind("<Destroy>", self._hide_tooltip)

    def _schedule_show(self, _event: object = None) -> None:
        self._cancel_scheduled()
        self._after_id = self.after(200, self._show_tooltip)

    def _cancel_scheduled(self) -> None:
        if self._after_id is not None:
            with suppress(tk.TclError):
                self.after_cancel(self._after_id)
            self._after_id = None

    def _toggle_tooltip(self, _event: object = None) -> None:
        if self._tip_window is not None:
            self._hide_tooltip()
        else:
            self._show_tooltip()

    def _show_tooltip(self) -> None:
        self._cancel_scheduled()
        if self._tip_window is not None:
            return
        try:
            root = self.winfo_toplevel()
            x = self.winfo_rootx() + 10
            y = self.winfo_rooty() + self.winfo_height() + 6
            screen_w = self.winfo_screenwidth()
        except tk.TclError:
            return

        dark = ctk.get_appearance_mode().lower() == "dark"
        bg = "#111827" if dark else "#FFFFFF"
        fg = "#F1F5F9" if dark else "#0F172A"
        border = "#475569" if dark else "#CBD5E1"

        tip = tk.Toplevel(root)
        tip.wm_overrideredirect(True)
        with suppress(tk.TclError):
            tip.wm_attributes("-topmost", True)

        frame = tk.Frame(tip, bg=border, padx=1, pady=1)
        frame.pack()
        lbl = tk.Label(
            frame,
            text=self._tooltip_text,
            bg=bg,
            fg=fg,
            justify="left",
            wraplength=self._wraplength,
            padx=10,
            pady=7,
            font=(theme.FONT_FAMILY, 11),
        )
        lbl.pack()

        tip.update_idletasks()
        tip_w = tip.winfo_reqwidth()
        if x + tip_w + 12 > screen_w:
            x = max(12, screen_w - tip_w - 12)
        tip.wm_geometry(f"+{x}+{y}")
        with suppress(tk.TclError):
            tip.lift()
        self._tip_window = tip

    def _hide_tooltip(self, _event: object = None) -> None:
        self._cancel_scheduled()
        if self._tip_window is not None:
            with suppress(tk.TclError):
                self._tip_window.destroy()
            self._tip_window = None
