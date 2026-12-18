"""Lightweight terminal progress spinner (stderr, TTY only, ASCII-safe)."""

from __future__ import annotations

import shutil
import sys
import threading
import time

_FRAMES = ("|", "/", "-", "\\")


class ScanProgress:
    """Animated one-line status shown while checks run, so long scans don't look frozen.

    Writes to stderr only when it is an interactive terminal: JSON on stdout, scheduled
    tasks and redirected output stay untouched. ASCII frames keep cp1252/cp850 consoles safe.
    """

    def __init__(self, total: int, stream=None, interval: float = 0.12) -> None:
        self.total = max(total, 1)
        self.stream = stream if stream is not None else sys.stderr
        self.interval = interval
        self.enabled = bool(getattr(self.stream, "isatty", lambda: False)())
        self._label = "starting"
        self._index = 0
        self._started = time.monotonic()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_len = 0

    def __enter__(self) -> "ScanProgress":
        try:
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
        if self.enabled:
            self._thread = threading.Thread(target=self._run, name="vision-progress", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def update(self, index: int, label: str) -> None:
        """Set the number of finished modules and the label of those still running."""
        with self._lock:
            self._index = index
            self._label = label

    def close(self) -> None:
        if not self.enabled:
            return
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
            self._thread = None
        self._write("\r" + " " * self._last_len + "\r")
        self.enabled = False

    def _run(self) -> None:
        frame = 0
        while not self._stop.is_set():
            with self._lock:
                idx, label = self._index, self._label
            elapsed = int(time.monotonic() - self._started)
            line = f"{_FRAMES[frame % len(_FRAMES)]} Scanning [{idx}/{self.total} done] {label}...  {elapsed}s"
            width = shutil.get_terminal_size((100, 20)).columns - 1
            if len(line) > width:  # a wrapped line breaks the \r redraw
                line = line[: max(width - 3, 10)] + "..."
            pad = max(self._last_len - len(line), 0)
            self._write("\r" + line + " " * pad)
            self._last_len = len(line)
            frame += 1
            self._stop.wait(self.interval)

    def _write(self, text: str) -> None:
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):
            self._stop.set()
