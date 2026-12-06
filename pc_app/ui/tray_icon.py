from __future__ import annotations

import threading
from typing import Callable, Optional

from PIL import Image
import pystray

from pc_app.config import APP_DISPLAY_NAME, get_resource_path
from pc_app.core.service_controller import ServiceMode


class TrayController:
    """Windows System Tray icon controller using pystray."""

    def __init__(
        self,
        on_show: Callable[[], None],
        on_toggle_vpn: Callable[[], None],
        on_toggle_socks: Callable[[], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._on_show = on_show
        self._on_toggle_vpn = on_toggle_vpn
        self._on_toggle_socks = on_toggle_socks
        self._on_exit = on_exit
        self._mode = ServiceMode.STOPPED
        self._icon: Optional[pystray.Icon] = None

    def start(self) -> None:
        icon_path = get_resource_path("icon.ico")
        if icon_path.exists():
            image = Image.open(icon_path)
        else:
            image = Image.new("RGBA", (64, 64), (103, 80, 164, 255))

        self._icon = pystray.Icon(
            "TgByeDpiPC",
            image,
            APP_DISPLAY_NAME,
            menu=self._build_menu(),
        )
        threading.Thread(target=self._icon.run, name="TrayIcon", daemon=True).start()

    def update_mode(self, mode: ServiceMode) -> None:
        self._mode = mode
        if self._icon is not None:
            try:
                self._icon.menu = self._build_menu()
                if mode == ServiceMode.VPN:
                    self._icon.title = f"{APP_DISPLAY_NAME} — VPN активен"
                elif mode == ServiceMode.SOCKS_ONLY:
                    self._icon.title = f"{APP_DISPLAY_NAME} — SOCKS5 активен"
                else:
                    self._icon.title = f"{APP_DISPLAY_NAME} — Остановлен"
            except Exception:
                pass

    def stop(self) -> None:
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
            self._icon = None

    def _build_menu(self) -> pystray.Menu:
        vpn_label = (
            "Остановить VPN" if self._mode == ServiceMode.VPN else "Включить VPN"
        )
        socks_label = (
            "Остановить SOCKS5"
            if self._mode == ServiceMode.SOCKS_ONLY
            else "Только SOCKS5"
        )
        return pystray.Menu(
            pystray.MenuItem("Открыть окно", lambda icon, item: self._on_show(), default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(vpn_label, lambda icon, item: self._on_toggle_vpn()),
            pystray.MenuItem(socks_label, lambda icon, item: self._on_toggle_socks()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Выход", lambda icon, item: self._on_exit()),
        )
