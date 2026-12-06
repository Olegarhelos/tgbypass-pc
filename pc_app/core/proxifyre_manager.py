from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import threading
import time
import winreg
from pathlib import Path
from typing import List, Optional, Tuple

from pc_app.config import get_local_appdata_dir, get_resource_path
from pc_app.logger import ProxyLogger


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_winpkfilter_installed() -> bool:
    """Check whether Windows Packet Filter driver service (ndisrd) is registered."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        res = subprocess.run(
            ["sc.exe", "query", "ndisrd"],
            capture_output=True,
            text=True,
            creationflags=creation_flags,
            timeout=5,
        )
        if res.returncode == 0:
            return True
    except Exception:
        pass
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\ndisrd"
        ):
            return True
    except OSError:
        return False


def install_winpkfilter_driver() -> Tuple[bool, str]:
    """Install the bundled Windows Packet Filter x64 MSI driver with elevation if needed."""
    if is_winpkfilter_installed():
        return True, "Драйвер Windows Packet Filter уже установлен."

    msi_path = get_resource_path("bin", "Windows.Packet.Filter.3.6.2.1.x64.msi")
    if not msi_path.exists():
        return False, f"Файл установщика не найден: {msi_path}"

    ProxyLogger.i(f"Installing Windows Packet Filter driver from {msi_path}...")
    try:
        if is_admin():
            res = subprocess.run(
                ["msiexec.exe", "/i", str(msi_path), "/qn", "/norestart"],
                capture_output=True,
                text=True,
                timeout=90,
            )
            if res.returncode not in (0, 3010):
                return False, f"msiexec завершился с кодом {res.returncode}: {res.stderr.strip()}"
        else:
            # Elevate msiexec via ShellExecuteW runas
            params = f'/i "{msi_path}" /qn /norestart'
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", "msiexec.exe", params, None, 0
            )
            if ret <= 32:
                return False, f"Запуск установщика с правами администратора отменён (код {ret})."
            # Poll for installation completion up to 45s
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if is_winpkfilter_installed():
                    break
                time.sleep(1.0)

        if is_winpkfilter_installed():
            ProxyLogger.i("Windows Packet Filter driver installed successfully")
            return True, "Драйвер Windows Packet Filter успешно установлен!"
        return False, "Установка не завершилась или драйвер ndisrd не обнаружен."
    except Exception as exc:
        ProxyLogger.e("Failed to install Windows Packet Filter driver", exc)
        return False, f"Ошибка установки драйвера: {exc}"


class WindowsSystemProxy:
    """Sets and restores Windows per-user WinINET SOCKS proxy in registry."""

    _REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    _INTERNET_OPTION_SETTINGS_CHANGED = 39
    _INTERNET_OPTION_REFRESH = 37

    def __init__(self) -> None:
        self._active = False
        self._prev_enable: Optional[int] = None
        self._prev_server: Optional[str] = None

    def enable(self, socks_port: int) -> None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, self._REG_PATH, 0, winreg.KEY_READ | winreg.KEY_WRITE
            ) as key:
                try:
                    self._prev_enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except FileNotFoundError:
                    self._prev_enable = 0
                try:
                    self._prev_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except FileNotFoundError:
                    self._prev_server = ""

                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(
                    key, "ProxyServer", 0, winreg.REG_SZ, f"socks=127.0.0.1:{socks_port}"
                )
            self._notify()
            self._active = True
            ProxyLogger.i(f"Windows System Proxy enabled -> socks=127.0.0.1:{socks_port}")
        except Exception as exc:
            ProxyLogger.w(f"Could not enable Windows System Proxy: {exc}")

    def restore(self) -> None:
        if not self._active:
            return
        self._active = False
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, self._REG_PATH, 0, winreg.KEY_WRITE
            ) as key:
                winreg.SetValueEx(
                    key, "ProxyEnable", 0, winreg.REG_DWORD, int(self._prev_enable or 0)
                )
                if self._prev_server:
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, self._prev_server)
                else:
                    try:
                        winreg.DeleteValue(key, "ProxyServer")
                    except FileNotFoundError:
                        pass
            self._notify()
            ProxyLogger.i("Windows System Proxy restored")
        except Exception as exc:
            ProxyLogger.w(f"Could not restore Windows System Proxy: {exc}")

    @classmethod
    def _notify(cls) -> None:
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(None, cls._INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
            wininet.InternetSetOptionW(None, cls._INTERNET_OPTION_REFRESH, None, 0)
        except Exception:
            pass


class ProxiFyreManager:
    """Manages transparent Windows Per-App routing via ProxiFyre v2.9.0."""

    EXCLUDES = [
        "ciadpi.exe",
        "ProxiFyre.exe",
        "ProxiFyreUI.exe",
        "TgByeDpiPC.exe",
        "python.exe",
        "pythonw.exe",
    ]

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._log_thread: Optional[threading.Thread] = None
        self._running = False

    @property
    def running(self) -> bool:
        with self._lock:
            return self._running and self._proc is not None and self._proc.poll() is None

    @staticmethod
    def get_source_dir() -> Path:
        return get_resource_path("bin", "proxifyre")

    @staticmethod
    def get_runtime_dir() -> Path:
        return get_local_appdata_dir() / "proxifyre"

    def ensure_runtime_staged(self) -> Path:
        src = self.get_source_dir()
        dst = self.get_runtime_dir()
        dst.mkdir(parents=True, exist_ok=True)
        if not src.exists():
            raise FileNotFoundError(f"ProxiFyre source directory not found: {src}")

        for item in src.iterdir():
            if item.is_file():
                target = dst / item.name
                if (not target.exists()) or (target.stat().st_size != item.stat().st_size):
                    shutil.copy2(item, target)
        return dst

    @staticmethod
    def build_config(
        app_names: List[str],
        socks_port: int = 1080,
        proxy_dns: bool = True,
    ) -> dict:
        clean_apps = [a.strip() for a in app_names if a.strip()]
        cfg: dict = {
            "logLevel": "Info",
            "bypassLan": True,
            "proxies": [
                {
                    "id": "master",
                    "appNames": clean_apps,
                    "socks5ProxyEndpoint": f"127.0.0.1:{socks_port}",
                    "socks5Transport": "TCP",
                    "supportedProtocols": ["TCP", "UDP"],
                    "supportedAddressFamilies": ["IPv4"],
                }
            ],
            "excludes": list(ProxiFyreManager.EXCLUDES),
        }
        if proxy_dns:
            cfg["dns"] = {
                "mode": "Proxy",
                "proxyId": "master",
                "serverOverride": "1.1.1.1",
            }
        else:
            cfg["dns"] = {
                "mode": "Direct",
            }
        return cfg

    def write_config(
        self,
        app_names: List[str],
        socks_port: int = 1080,
        proxy_dns: bool = True,
    ) -> Path:
        runtime_dir = self.ensure_runtime_staged()
        cfg_path = runtime_dir / "app-config.json"
        cfg = self.build_config(app_names=app_names, socks_port=socks_port, proxy_dns=proxy_dns)
        cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
        return cfg_path

    def start(
        self,
        app_names: List[str],
        socks_port: int = 1080,
        proxy_dns: bool = True,
    ) -> bool:
        with self._lock:
            if self._running and self._proc is not None and self._proc.poll() is None:
                ProxyLogger.w("ProxiFyre is already running")
                return True

            if not is_winpkfilter_installed():
                ProxyLogger.e("Windows Packet Filter (ndisrd) driver is not installed")
                return False

            if not app_names:
                ProxyLogger.w("No target apps selected for Per-App routing")
                return False

            try:
                cfg_path = self.write_config(
                    app_names=app_names, socks_port=socks_port, proxy_dns=proxy_dns
                )
            except Exception as exc:
                ProxyLogger.e("Failed to prepare ProxiFyre configuration", exc)
                return False

            runtime_dir = cfg_path.parent
            exe_path = runtime_dir / "ProxiFyre.exe"
            if not exe_path.exists():
                ProxyLogger.e(f"ProxiFyre.exe not found at {exe_path}")
                return False

            cmd = [str(exe_path)]
            if not is_admin():
                cmd.append("--allow-not-admin")
                ProxyLogger.w(
                    "Running without Administrator privileges: ProxiFyre started in --allow-not-admin mode"
                )

            ProxyLogger.i(
                f"Starting ProxiFyre Per-App router ({len(app_names)} app rules -> 127.0.0.1:{socks_port})"
            )
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(runtime_dir),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    creationflags=creation_flags,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
            except Exception as exc:
                ProxyLogger.e("Failed to launch ProxiFyre.exe", exc)
                return False

            self._proc = proc
            self._running = True
            self._log_thread = threading.Thread(
                target=self._read_output,
                args=(proc,),
                name="ProxiFyre-LogReader",
                daemon=True,
            )
            self._log_thread.start()

        # Verify ProxiFyre did not exit immediately on startup
        time.sleep(0.8)
        if proc.poll() is not None:
            ProxyLogger.e(f"ProxiFyre exited prematurely with code {proc.returncode}")
            with self._lock:
                self._running = False
                self._proc = None
            return False

        ProxyLogger.i(f"ProxiFyre active (pid={proc.pid})")
        return True

    def stop(self) -> None:
        with self._lock:
            self._running = False
            proc = self._proc
            self._proc = None

        if proc is None:
            return

        try:
            if proc.poll() is None:
                ProxyLogger.i(f"Stopping ProxiFyre (pid={proc.pid})...")
                # ProxiFyre in console mode exits gracefully on CTRL_BREAK / terminate
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.5)
        except Exception as exc:
            ProxyLogger.w(f"Error stopping ProxiFyre: {exc}")
        finally:
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass
            ProxyLogger.i("ProxiFyre stopped")

    def _read_output(self, proc: subprocess.Popen) -> None:
        try:
            if proc.stdout is None:
                return
            for line in proc.stdout:
                txt = line.strip()
                if txt:
                    ProxyLogger.d(f"[ProxiFyre] {txt}")
        except Exception:
            pass
