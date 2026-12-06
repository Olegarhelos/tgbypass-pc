from __future__ import annotations

import ctypes
import sys
from pathlib import Path
from typing import Optional

# Ensure repo root is importable when running pc_app/main.py directly
if __package__ is None or __package__ == "":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pc_app.config import APP_DISPLAY_NAME, load_config
from pc_app.core.service_controller import ServiceController
from pc_app.logger import ProxyLogger
from pc_app.ui.app_window import AppWindow
from pc_app.ui.tray_icon import TrayController


_ERROR_ALREADY_EXISTS = 183
_mutex_handle: Optional[int] = None


def _acquire_single_instance_mutex() -> bool:
    global _mutex_handle
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        handle = kernel32.CreateMutexW(None, True, "Local\\TgByeDpiPC_SingleInstance")
        if kernel32.GetLastError() == _ERROR_ALREADY_EXISTS:
            if handle:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
            return False
        _mutex_handle = handle
        return True
    except Exception:
        return True


def _release_single_instance_mutex() -> None:
    global _mutex_handle
    if _mutex_handle:
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.ReleaseMutex(ctypes.c_void_p(_mutex_handle))
            kernel32.CloseHandle(ctypes.c_void_p(_mutex_handle))
        except Exception:
            pass
        _mutex_handle = None


def main() -> int:
    if not _acquire_single_instance_mutex():
        ctypes.windll.user32.MessageBoxW(
            None,
            "Приложение уже запущено. Проверьте значок в области уведомлений (трее).",
            APP_DISPLAY_NAME,
            0x40,
        )
        return 0

    try:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

        config = load_config()
        ProxyLogger.enable_file_logging()
        controller = ServiceController(config)
        ProxyLogger.i(f"{APP_DISPLAY_NAME} (PC) запущен")

        window = AppWindow(config=config, controller=controller)
        tray = TrayController(
            on_show=window.show_window,
            on_toggle_vpn=window.toggle_vpn_threadsafe,
            on_toggle_socks=window.toggle_socks_threadsafe,
            on_exit=window.exit_app,
        )
        window.attach_tray(tray)
        tray.start()
        args = sys.argv[1:]
        if "--minimized" in args:
            window.root.withdraw()
        if "--start-vpn" in args:
            window.root.after(400, window._on_vpn_button_click)
        window.run()
        return 0
    finally:
        _release_single_instance_mutex()


if __name__ == "__main__":
    raise SystemExit(main())
