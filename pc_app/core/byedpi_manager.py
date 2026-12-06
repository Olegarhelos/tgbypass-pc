from __future__ import annotations

import shlex
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import List, Optional, Tuple

from pc_app.config import DEFAULT_BYEDPI_STRATEGY, get_resource_path
from pc_app.logger import ProxyLogger


_LINUX_ONLY_FLAGS = {
    "-S",
    "--md5sig",
    "-F",
    "--tfo",
    "-Y",
    "--drop-sack",
    "-D",
    "--daemon",
    "-E",
    "--transparent",
}


def sanitize_windows_strategy(strategy: str) -> Tuple[List[str], List[str]]:
    """Split strategy args (preserving quoted values) and strip Linux-only flags."""
    try:
        tokens = shlex.split(strategy.strip())
    except ValueError:
        tokens = strategy.strip().split()
    clean: List[str] = []
    stripped: List[str] = []
    for tok in tokens:
        if tok in _LINUX_ONLY_FLAGS:
            stripped.append(tok)
        else:
            clean.append(tok)
    return clean, stripped


class ByeDpiManager:
    """Manages the Windows ciadpi.exe local anti-DPI SOCKS5 process."""

    DEFAULT_STRATEGY = DEFAULT_BYEDPI_STRATEGY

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
    def find_binary() -> Path:
        return get_resource_path("bin", "ciadpi.exe")

    def build_args(self, ip: str = "127.0.0.1", port: int = 1081, strategy: str = DEFAULT_STRATEGY) -> List[str]:
        exe = str(self.find_binary())
        tokens, stripped = sanitize_windows_strategy(strategy)
        if stripped:
            ProxyLogger.w(
                f"Removed Linux-only ByeDPI flags for Windows: {' '.join(stripped)}"
            )
        return [
            exe,
            "--ip",
            ip,
            "--port",
            str(port),
            "--max-conn",
            "2048",
            "--buf-size",
            "65536",
            *tokens,
        ]

    def start(
        self,
        ip: str = "127.0.0.1",
        port: int = 1081,
        strategy: str = DEFAULT_STRATEGY,
    ) -> bool:
        with self._lock:
            if self._running and self._proc is not None and self._proc.poll() is None:
                ProxyLogger.w("ByeDPI is already running")
                return True

            exe_path = self.find_binary()
            if not exe_path.exists():
                ProxyLogger.e(f"ByeDPI binary not found: {exe_path}")
                return False

            cmd = self.build_args(ip=ip, port=port, strategy=strategy)
            ProxyLogger.i(f"Starting ByeDPI: {' '.join(cmd)}")

            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.Popen(
                    cmd,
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
                ProxyLogger.e("Failed to launch ciadpi.exe", exc)
                return False

            self._proc = proc
            self._running = True
            self._log_thread = threading.Thread(
                target=self._read_output,
                args=(proc,),
                name="ByeDpi-LogReader",
                daemon=True,
            )
            self._log_thread.start()

        # Wait up to 2s for listening port readiness
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                ProxyLogger.e(f"ciadpi.exe exited prematurely with code {proc.returncode}")
                with self._lock:
                    self._running = False
                    self._proc = None
                return False
            try:
                with socket.create_connection((ip, port), timeout=0.25):
                    ProxyLogger.i(f"ByeDPI listening on {ip}:{port} (pid={proc.pid})")
                    return True
            except OSError:
                time.sleep(0.08)

        if proc.poll() is not None:
            ProxyLogger.e(f"ciadpi.exe failed to bind {ip}:{port} (exit={proc.returncode})")
            with self._lock:
                self._running = False
                self._proc = None
            return False

        ProxyLogger.w(f"ByeDPI started (pid={proc.pid}) on {ip}:{port}")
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
                ProxyLogger.i(f"Stopping ByeDPI (pid={proc.pid})...")
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.5)
        except Exception as exc:
            ProxyLogger.w(f"Error stopping ByeDPI: {exc}")
        finally:
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass
            ProxyLogger.i("ByeDPI stopped")

    def _read_output(self, proc: subprocess.Popen) -> None:
        try:
            if proc.stdout is None:
                return
            for line in proc.stdout:
                txt = line.strip()
                if txt:
                    ProxyLogger.d(f"[ciadpi] {txt}")
        except Exception:
            pass
