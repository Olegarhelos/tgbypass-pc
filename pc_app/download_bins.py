from __future__ import annotations

import shutil
import tempfile
import urllib.request
import zipfile
from pathlib import Path


BYEDPI_URL = "https://github.com/hufrea/byedpi/releases/download/v0.17.3/byedpi-17.3-x86_64-w64.zip"
PROXIFYRE_URL = "https://github.com/wiresock/proxifyre/releases/download/v2.9.0/ProxiFyre-v2.9.0-x64.zip"
WINPKFILTER_URL = (
    "https://github.com/wiresock/ndisapi/releases/download/v3.6.2/"
    "Windows.Packet.Filter.3.6.2.1.x64.msi"
)


def _download(url: str, dest: Path) -> None:
    print(f"Downloading {url} -> {dest}")
    req = urllib.request.Request(url, headers={"User-Agent": "TgByeDpiPC-Builder/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)


def main() -> int:
    bin_dir = Path(__file__).resolve().parent / "bin"
    proxifyre_dir = bin_dir / "proxifyre"
    bin_dir.mkdir(parents=True, exist_ok=True)
    proxifyre_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # 1. ByeDPI (ciadpi.exe)
        byedpi_zip = tmp_path / "byedpi.zip"
        _download(BYEDPI_URL, byedpi_zip)
        byedpi_ex = tmp_path / "byedpi_ex"
        with zipfile.ZipFile(byedpi_zip) as zf:
            zf.extractall(byedpi_ex)
        ciadpi = next(byedpi_ex.rglob("ciadpi.exe"), None)
        if ciadpi is None:
            raise FileNotFoundError("ciadpi.exe not found in ByeDPI archive")
        shutil.copy2(ciadpi, bin_dir / "ciadpi.exe")

        # 2. ProxiFyre
        pf_zip = tmp_path / "proxifyre.zip"
        _download(PROXIFYRE_URL, pf_zip)
        with zipfile.ZipFile(pf_zip) as zf:
            zf.extractall(proxifyre_dir)

        # 3. Windows Packet Filter MSI
        _download(WINPKFILTER_URL, bin_dir / "Windows.Packet.Filter.3.6.2.1.x64.msi")

    print(f"All Windows x64 binaries staged in {bin_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
