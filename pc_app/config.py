from __future__ import annotations

import json
import os
import sys
import winreg
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List


APP_DISPLAY_NAME = "TgWs + ByeDPI Hybrid"
APP_STORAGE_NAME = "TgByeDpiPC"
AUTOSTART_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "TgByeDpiPC"

# Proven Windows-compatible host-targeted anti-TSPU strategy for YouTube, googlevideo, Discord & Cloudflare WS
DEFAULT_BYEDPI_STRATEGY = (
    '-H :googlevideo.com -d 1 -s 3+s -o -10+se -a 1 '
    '-An -H ":youtube.com youtu.be ytimg.com ggpht.com googleapis.com" -o 3+s -s -10+se -a 1 '
    '-An -f -1 -t 4 -n www.google.com -o 3+s -s -10+se -a 1 '
    '-At,r,s -f -1 -t 5 -n www.google.com -s 1+s -a 1 '
    '-At,r,s -o 3+s -s -10+se -a 1'
)

APP_PRESETS: Dict[str, List[str]] = {
    "Telegram": ["Telegram", "AyuGram", "Kotatogram", "Unigram"],
    "Discord": ["Discord", "Discord\\Update.exe", "DiscordPTB", "DiscordCanary", "Vesktop"],
    "Chrome": ["chrome"],
    "Edge": ["msedge"],
    "Firefox": ["firefox"],
    "Yandex": ["browser"],
    "Opera": ["opera", "opera_gx"],
    "Brave": ["brave"],
}

DEFAULT_SELECTED_PRESETS = ["Telegram", "Discord", "Opera", "Chrome", "Edge", "Yandex"]


def get_resource_path(*parts: str) -> Path:
    """Resolve resource path both in source mode and inside PyInstaller bundle."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    candidate = base.joinpath(*parts)
    if candidate.exists():
        return candidate
    # Fallback when running from pc_app/ or repo root
    local = Path(__file__).resolve().parent.joinpath(*parts)
    if local.exists():
        return local
    repo_root = Path(__file__).resolve().parent.parent.joinpath(*parts)
    if repo_root.exists():
        return repo_root
    return candidate


def get_appdata_dir() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    path = Path(appdata) / APP_STORAGE_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_local_appdata_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    path = Path(local) / APP_STORAGE_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_config_path() -> Path:
    return get_appdata_dir() / "config.json"


@dataclass
class AppConfig:
    selected_presets: List[str] = field(default_factory=lambda: list(DEFAULT_SELECTED_PRESETS))
    custom_apps: List[str] = field(default_factory=list)
    byedpi_strategy: str = DEFAULT_BYEDPI_STRATEGY
    bypass_ru: bool = True
    proxy_dns: bool = True
    system_proxy_in_socks_mode: bool = False
    socks_port: int = 1080
    byedpi_port: int = 1081

    def get_proxifyre_app_names(self) -> List[str]:
        names: List[str] = []
        seen = set()
        for preset in self.selected_presets:
            for app_name in APP_PRESETS.get(preset, []):
                low = app_name.lower()
                if low not in seen:
                    seen.add(low)
                    names.append(app_name)
        for custom in self.custom_apps:
            cleaned = custom.strip()
            if cleaned:
                low = cleaned.lower()
                if low not in seen:
                    seen.add(low)
                    names.append(cleaned)
        return names


def load_config() -> AppConfig:
    path = get_config_path()
    if not path.exists():
        cfg = AppConfig()
        save_config(cfg)
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return AppConfig()
        return AppConfig(
            selected_presets=list(raw.get("selected_presets", DEFAULT_SELECTED_PRESETS)),
            custom_apps=list(raw.get("custom_apps", [])),
            byedpi_strategy=str(raw.get("byedpi_strategy", DEFAULT_BYEDPI_STRATEGY)),
            bypass_ru=bool(raw.get("bypass_ru", True)),
            proxy_dns=bool(raw.get("proxy_dns", True)),
            system_proxy_in_socks_mode=bool(raw.get("system_proxy_in_socks_mode", False)),
            socks_port=int(raw.get("socks_port", 1080)),
            byedpi_port=int(raw.get("byedpi_port", 1081)),
        )
    except Exception:
        return AppConfig()


def save_config(cfg: AppConfig) -> None:
    path = get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(cfg), indent=2, ensure_ascii=False), encoding="utf-8")


def get_autostart_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --start-vpn --minimized'
    dist_exe = Path(__file__).resolve().parent / "dist" / "TgByeDpiPC" / "TgByeDpiPC.exe"
    if dist_exe.is_file():
        return f'"{dist_exe}" --start-vpn --minimized'
    py_exe = Path(sys.executable)
    pyw_exe = py_exe.with_name("pythonw.exe")
    runner = pyw_exe if pyw_exe.is_file() else py_exe
    main_py = Path(__file__).resolve().parent / "main.py"
    return f'"{runner}" "{main_py}" --start-vpn --minimized'


def is_autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            return bool(str(val).strip())
    except OSError:
        return False


def set_autostart_enabled(enabled: bool) -> bool:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            if enabled:
                winreg.SetValueEx(
                    key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, get_autostart_command()
                )
            else:
                try:
                    winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False
