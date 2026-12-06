from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import certifi
import customtkinter


def main() -> int:
    pc_app_dir = Path(__file__).resolve().parent
    repo_root = pc_app_dir.parent
    icon_path = repo_root / "icon.ico"
    bin_dir = pc_app_dir / "bin"
    entry_script = pc_app_dir / "main.py"

    dist_dir = pc_app_dir / "dist"
    work_dir = pc_app_dir / "build"

    ctk_dir = Path(customtkinter.__file__).resolve().parent
    cert_pem = Path(certifi.where()).resolve()

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--noconsole",
        "--name",
        "TgByeDpiPC",
        "--icon",
        str(icon_path),
        "--paths",
        str(repo_root),
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(pc_app_dir),
        "--add-data",
        f"{bin_dir};bin",
        "--add-data",
        f"{icon_path};.",
        "--add-data",
        f"{ctk_dir};customtkinter",
        "--add-data",
        f"{cert_pem.parent};certifi",
        "--hidden-import",
        "pystray._win32",
        "--hidden-import",
        "PIL._tkinter_finder",
        "--collect-all",
        "cryptography",
        str(entry_script),
    ]

    print("Running PyInstaller:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(repo_root))
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
