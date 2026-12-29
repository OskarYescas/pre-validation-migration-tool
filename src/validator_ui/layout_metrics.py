"""Pure-Python layout and DPI sizing helpers (zero tkinter dependency for headless testing)."""

from __future__ import annotations


def compute_treeview_rowheight(linespace: int, *, min_height: int = 30) -> int:
    """Computes a comfortable Treeview row height from actual DPI-scaled font metrics."""
    if linespace <= 0:
        return min_height
    return max(min_height, round(linespace * 1.65) + 6)
