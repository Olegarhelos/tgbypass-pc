from __future__ import annotations

import atexit
import enum
import threading
from typing import Callable, List, Optional

from pc_app.config import AppConfig
from pc_app.core.byedpi_manager import ByeDpiManager
from pc_app.core.proxifyre_manager import (
    ProxiFyreManager,
    WindowsSystemProxy,
    is_winpkfilter_installed,
)
from pc_app.core.socks5_server import MasterSocks5Server
from pc_app.logger import ProxyLogger


class ServiceMode(str, enum.Enum):
    STOPPED = "stopped"
    VPN = "vpn"
    SOCKS_ONLY = "socks_only"


class ServiceController:
    """Orchestrates ByeDPI, Master SOCKS5 Server, ProxiFyre Per-App VPN, and System Proxy."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._mode = ServiceMode.STOPPED
        self._byedpi = ByeDpiManager()
        self._socks: Optional[MasterSocks5Server] = None
        self._proxifyre = ProxiFyreManager()
        self._sys_proxy = WindowsSystemProxy()
        self._listeners: List[Callable[[ServiceMode], None]] = []
        atexit.register(self.stop)

    @property
    def mode(self) -> ServiceMode:
        with self._lock:
            return self._mode

    def update_config(self, config: AppConfig) -> None:
        self._config = config
        if self._socks is not None:
            self._socks.set_bypass_ru(config.bypass_ru)

    def add_status_listener(self, cb: Callable[[ServiceMode], None]) -> None:
        if cb not in self._listeners:
            self._listeners.append(cb)

    def _notify(self, mode: ServiceMode) -> None:
        for cb in list(self._listeners):
            try:
                cb(mode)
            except Exception:
                pass

    def start_vpn(self) -> tuple[bool, str]:
        with self._lock:
            if self._mode == ServiceMode.VPN:
                return True, ""
            if self._mode != ServiceMode.STOPPED:
                self._stop_locked()

            if not is_winpkfilter_installed():
                return False, "DRIVER_MISSING"

            app_names = self._config.get_proxifyre_app_names()
            if not app_names:
                return False, "Выберите хотя бы одно приложение для Per-App маршрутизации."

            ok, err = self._start_core_locked()
            if not ok:
                self._stop_locked()
                return False, err

            pf_ok = self._proxifyre.start(
                app_names=app_names,
                socks_port=self._config.socks_port,
                proxy_dns=self._config.proxy_dns,
            )
            if not pf_ok:
                self._stop_locked()
                return False, "Не удалось запустить ProxiFyre (см. логи)."

            self._mode = ServiceMode.VPN
            self._notify(self._mode)
            ProxyLogger.i(
                f"Protection active (Per-App + ByeDPI + TgWS) for {len(app_names)} process rules"
            )
            return True, ""

    def start_socks_only(self) -> tuple[bool, str]:
        with self._lock:
            if self._mode == ServiceMode.SOCKS_ONLY:
                return True, ""
            if self._mode != ServiceMode.STOPPED:
                self._stop_locked()

            ok, err = self._start_core_locked()
            if not ok:
                self._stop_locked()
                return False, err

            if self._config.system_proxy_in_socks_mode:
                self._sys_proxy.enable(self._config.socks_port)

            self._mode = ServiceMode.SOCKS_ONLY
            self._notify(self._mode)
            ProxyLogger.i(
                f"Standalone SOCKS5 proxy active on 127.0.0.1:{self._config.socks_port}"
            )
            return True, ""

    def stop(self) -> None:
        with self._lock:
            if self._mode == ServiceMode.STOPPED:
                return
            self._stop_locked()
            self._mode = ServiceMode.STOPPED
            self._notify(self._mode)
            ProxyLogger.i("Protection stopped")

    def _start_core_locked(self) -> tuple[bool, str]:
        byedpi_ok = self._byedpi.start(
            ip="127.0.0.1",
            port=self._config.byedpi_port,
            strategy=self._config.byedpi_strategy,
        )
        if not byedpi_ok:
            ProxyLogger.w("ByeDPI engine failed to start, Master SOCKS5 will fallback to direct TCP")

        try:
            socks = MasterSocks5Server(
                host="127.0.0.1",
                port=self._config.socks_port,
                byedpi_port=self._config.byedpi_port,
                bypass_ru=self._config.bypass_ru,
            )
            socks.start()
            self._socks = socks
            return True, ""
        except Exception as exc:
            ProxyLogger.e("Failed to start Master SOCKS5 server", exc)
            return False, f"Ошибка запуска SOCKS5 сервера (порт {self._config.socks_port}): {exc}"

    def _stop_locked(self) -> None:
        self._sys_proxy.restore()
        try:
            self._proxifyre.stop()
        except Exception:
            pass
        if self._socks is not None:
            try:
                self._socks.stop()
            except Exception:
                pass
            self._socks = None
        try:
            self._byedpi.stop()
        except Exception:
            pass
