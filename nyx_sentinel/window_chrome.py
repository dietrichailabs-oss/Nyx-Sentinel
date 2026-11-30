"""Keep the REAL Windows title bar visually integrated with Sentinel's shell.

Use DWM to tint the native caption and caption text on supported Windows 11
builds, preserving Windows taskbar presence, Snap, native min/max/close, resize,
accessibility, and standard system menus. Older Windows builds can ignore the
DWM setting; do not replace the frame with a fragile borderless window.
"""
from __future__ import annotations
import os


def colorref(hex_rgb: str) -> int:
    """Convert RGB CSS hex to Win32 COLORREF (0x00bbggrr)."""
    digits = hex_rgb.lstrip("#")
    if len(digits) != 6 or any(ch not in "0123456789abcdefABCDEF" for ch in digits):
        raise ValueError("expected #RRGGBB")
    rr, gg, bb = (int(digits[i:i + 2], 16) for i in (0, 2, 4))
    return rr | (gg << 8) | (bb << 16)


def apply_caption_colors(root, background: str, foreground: str, *, dark: bool) -> bool:
    """Best effort native-frame styling, no privilege changes."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        import ctypes.wintypes
        root.update_idletasks()
        user = ctypes.windll.user32
        dwm = ctypes.windll.dwmapi
        user.GetParent.argtypes = [ctypes.wintypes.HWND]
        user.GetParent.restype = ctypes.wintypes.HWND
        dwm.DwmSetWindowAttribute.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.DWORD, ctypes.c_void_p, ctypes.wintypes.DWORD]
        dwm.DwmSetWindowAttribute.restype = ctypes.c_long
        child = root.winfo_id()
        hwnd = user.GetParent(child) or child
        # Windows 11: DWMWA_CAPTION_COLOR=35, TEXT_COLOR=36, BORDER_COLOR=34.
        # Earlier Windows: DWMWA_USE_IMMERSIVE_DARK_MODE=20 where supported.
        ok = False
        for attr, value in ((20, 1 if dark else 0),
                            (35, colorref(background)),
                            (36, colorref(foreground)),
                            (34, colorref(background))):
            v = ctypes.c_uint32(value)
            status = dwm.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), attr,
                                               ctypes.byref(v), ctypes.sizeof(v))
            if status == 0 and attr == 35:
                ok = True
        return ok
    except (AttributeError, OSError, ValueError, RuntimeError):
        return False
