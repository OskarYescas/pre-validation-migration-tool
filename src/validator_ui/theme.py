"""Design tokens, adaptive Light/Dark colors, fonts, and styled Treeview helpers."""

from __future__ import annotations

from contextlib import suppress
from tkinter import font as tkfont
from tkinter import ttk

import customtkinter as ctk

# Adaptive (light, dark) color pairs inspired by Google Workspace & Migration Planner.
PRIMARY = ("#1A73E8", "#4DA3FF")
PRIMARY_HOVER = ("#1557B0", "#2F86E6")
SURFACE_BG = ("#F8FAFC", "#14181F")
CARD_BG = ("#FFFFFF", "#1E242E")
SIDEBAR_BG = ("#F1F5F9", "#11151C")
BORDER = ("#CBD5E1", "#2F3947")
TEXT_PRIMARY = ("#0F172A", "#F1F5F9")
TEXT_MUTED = ("#475569", "#94A3B8")

SUCCESS = ("#137333", "#34D399")
SUCCESS_BG = ("#E6F4EA", "#132F23")
WARNING = ("#B06000", "#FBBF24")
WARNING_BG = ("#FEF7E0", "#332814")
DANGER = ("#C5221F", "#F87171")
DANGER_BG = ("#FCE8E6", "#351B1E")
NEUTRAL_BADGE = ("#475569", "#CBD5E1")
NEUTRAL_BADGE_BG = ("#E2E8F0", "#283241")

NAV_ACTIVE_BG = ("#E8F0FE", "#1D3456")
NAV_ACTIVE_TEXT = ("#1A73E8", "#8AB4F8")
NAV_HOVER_BG = ("#E2E8F0", "#1E293B")

FONT_FAMILY = "Helvetica"


def font_title() -> ctk.CTkFont:
    return ctk.CTkFont(size=20, weight="bold")


def font_heading() -> ctk.CTkFont:
    return ctk.CTkFont(size=15, weight="bold")


def font_subheading() -> ctk.CTkFont:
    return ctk.CTkFont(size=13, weight="bold")


def font_body() -> ctk.CTkFont:
    return ctk.CTkFont(size=12)


def font_small() -> ctk.CTkFont:
    return ctk.CTkFont(size=11)


def font_mono() -> ctk.CTkFont:
    return ctk.CTkFont(family="Courier", size=11)


def status_colors(status: str) -> tuple[tuple[str, str], tuple[str, str]]:
    """Returns (text_color, bg_color) pairs for profile/report status badges."""
    norm = status.strip().lower()
    if norm in {"verified", "pass"}:
        return SUCCESS, SUCCESS_BG
    if norm in {"failed", "fail", "error"}:
        return DANGER, DANGER_BG
    if norm in {"warn", "warning"}:
        return WARNING, WARNING_BG
    return NEUTRAL_BADGE, NEUTRAL_BADGE_BG


def resolved_color(pair: tuple[str, str]) -> str:
    """Resolves an adaptive (light, dark) color pair to the hex value for the active mode."""
    dark = ctk.get_appearance_mode().lower() == "dark"
    return pair[1] if dark else pair[0]


def compute_treeview_rowheight(linespace: int, *, min_height: int = 30) -> int:
    """Computes a comfortable Treeview row height from actual DPI-scaled font metrics."""
    if linespace <= 0:
        return min_height
    return max(min_height, round(linespace * 1.65) + 6)


def configure_treeview_style(style_name: str = "Validator.Treeview") -> None:
    """Styles ttk.Treeview to match Light/Dark mode with DPI-aware row heights."""
    mode = ctk.get_appearance_mode().lower()
    dark = mode == "dark"
    bg = "#1E242E" if dark else "#FFFFFF"
    fg = "#F1F5F9" if dark else "#0F172A"
    heading_bg = "#27303F" if dark else "#F1F5F9"
    heading_fg = "#E2E8F0" if dark else "#1E293B"
    selected_bg = "#1D3456" if dark else "#D2E3FC"
    selected_fg = "#FFFFFF" if dark else "#0F172A"

    # Measure actual rendered font height so Windows 125%/150%/200% DPI scaling never squashes rows.
    linespace = 16
    with suppress(Exception):
        probe_font = tkfont.Font(family=FONT_FAMILY, size=11)
        linespace = int(probe_font.metrics("linespace"))
    row_height = compute_treeview_rowheight(linespace)
    heading_pad_y = max(6, round(linespace * 0.35))

    style = ttk.Style()
    with suppress(Exception):
        style.theme_use("clam")

    style.configure(
        style_name,
        background=bg,
        foreground=fg,
        fieldbackground=bg,
        borderwidth=0,
        rowheight=row_height,
        font=(FONT_FAMILY, 11),
    )
    style.map(
        style_name,
        background=[("selected", selected_bg)],
        foreground=[("selected", selected_fg)],
    )
    style.configure(
        f"{style_name}.Heading",
        background=heading_bg,
        foreground=heading_fg,
        relief="flat",
        font=(FONT_FAMILY, 11, "bold"),
        padding=(8, heading_pad_y),
    )
    style.map(
        f"{style_name}.Heading",
        background=[("active", selected_bg)],
    )


def apply_treeview_status_tags(tree: ttk.Treeview) -> None:
    """Applies Light/Dark-aware row highlight tags for PASS/WARN/FAIL."""
    dark = ctk.get_appearance_mode().lower() == "dark"
    if dark:
        tree.tag_configure("FAIL", foreground="#FCA5A5", background="#2B181B")
        tree.tag_configure("WARN", foreground="#FCD34D", background="#2B2414")
        tree.tag_configure("SKIPPED", foreground="#94A3B8", background="#1E242E")
        tree.tag_configure("PASS", foreground="#6EE7B7", background="#1E242E")
    else:
        tree.tag_configure("FAIL", foreground="#B91C1C", background="#FEF2F2")
        tree.tag_configure("WARN", foreground="#92400E", background="#FFFBEB")
        tree.tag_configure("SKIPPED", foreground="#64748B", background="#F8FAFC")
        tree.tag_configure("PASS", foreground="#15803D", background="#FFFFFF")
