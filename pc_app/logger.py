from __future__ import annotations

import os
import threading
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Callable, IO, List, Optional


class _ProxyLogger:
    """Thread-safe real-time ring-buffer logger matching Android ProxyLogger."""

    MAX_LOGS = 1000

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._logs: deque[str] = deque(maxlen=self.MAX_LOGS)
        self._subscribers: list[Callable[[str], None]] = []
        self._file: Optional[IO[str]] = None

    def enable_file_logging(self, path: Optional[Path] = None) -> None:
        if path is None:
            local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            path = Path(local) / "TgByeDpiPC" / "app.log"
        with self._lock:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                if self._file is not None:
                    self._file.close()
                self._file = open(path, "w", encoding="utf-8", errors="replace")
            except Exception:
                self._file = None

    def i(self, message: str) -> None:
        self._append("I", message)

    def w(self, message: str) -> None:
        self._append("W", message)

    def e(self, message: str, exc: Optional[BaseException] = None) -> None:
        if exc is not None:
            detail = str(exc) or type(exc).__name__
            message = f"{message} ({detail})"
        self._append("E", message)

    def d(self, message: str) -> None:
        self._append("D", message)

    def get_logs(self) -> List[str]:
        with self._lock:
            return list(self._logs)

    def clear(self) -> None:
        with self._lock:
            self._logs.clear()
            subs = list(self._subscribers)
        for cb in subs:
            try:
                cb("__CLEAR__")
            except Exception:
                pass

    def subscribe(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    def _append(self, level: str, message: str) -> None:
        now = datetime.now()
        ts = now.strftime("%H:%M:%S") + f".{now.microsecond // 1000:03d}"
        entry = f"{ts} [{level}] {message}"
        with self._lock:
            self._logs.append(entry)
            if self._file is not None:
                try:
                    self._file.write(entry + "\n")
                    self._file.flush()
                except Exception:
                    pass
            subs = list(self._subscribers)
        for cb in subs:
            try:
                cb(entry)
            except Exception:
                pass


ProxyLogger = _ProxyLogger()
