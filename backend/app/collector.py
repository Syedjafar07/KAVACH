"""Reads the demo site's access log as it grows and feeds Kavach.

Every second: read new log lines, store the raw requests, add them to per-IP windows, and
analyse each window once it has closed (a few seconds after its end).
"""

import asyncio
import threading
from datetime import timedelta

from . import config
from . import database as db
from .logparse import parse_line
from .windows import WindowAggregator

KEEP_REQUESTS = 20000


class Collector:
    def __init__(self):
        self.offset = 0
        self.partial = b""
        self.agg = WindowAggregator()
        self.capture = None          # list while a baseline is being recorded
        self.eval_id = None          # set while the lab evaluation is running
        self.lock = threading.Lock()
        self._task = None
        self.errors = 0

    # ---- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        path = config.ACCESS_LOG
        self.offset = path.stat().st_size if path.exists() else 0   # ignore history from earlier sessions
        self._task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        if self._task:
            self._task.cancel()

    async def _loop(self):
        while True:
            await asyncio.sleep(1)
            try:
                await asyncio.to_thread(self.poll)
            except Exception as exc:       # keep watching even if one pass fails
                self.errors += 1
                print(f"[kavach] collector error: {exc!r}")

    # ---- one pass -----------------------------------------------------------
    def poll(self) -> None:
        with self.lock:
            records = self._read_new()
            if records:
                self._store_requests(records)
                for rec in records:
                    self.agg.add(rec)
            closed = self.agg.pop_closed(db.utcnow() - timedelta(seconds=config.FLUSH_DELAY))
        self._dispatch(closed)

    def _read_new(self) -> list:
        path = config.ACCESS_LOG
        if not path.exists():
            self.offset, self.partial = 0, b""
            return []
        size = path.stat().st_size
        if size < self.offset:                      # the log was cleared
            self.offset, self.partial = 0, b""
        if size == self.offset:
            return []
        with open(path, "rb") as f:
            f.seek(self.offset)
            data = f.read(size - self.offset)
        self.offset += len(data)
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()                  # last piece may be a half-written line
        records = (parse_line(line.decode("utf-8", "replace")) for line in lines if line.strip())
        return [r for r in records if r]

    def _store_requests(self, records: list) -> None:
        rows = [(db.to_iso(r["ts"]), r["ip"], r["method"], r["path"], r["status"], r["bytes"], r["ua"])
                for r in records]
        with db.get_conn() as conn:
            conn.executemany(
                "INSERT INTO requests (ts, ip, method, path, status, bytes, ua) VALUES (?,?,?,?,?,?,?)", rows)
            conn.execute("DELETE FROM requests WHERE id < (SELECT MAX(id) FROM requests) - ?", (KEEP_REQUESTS,))

    def _dispatch(self, windows: list) -> None:
        from . import service
        if not windows:
            return
        rest = []
        with self.lock:
            for w in windows:
                if self.capture is not None and w["lab_label"] == "baseline":
                    self.capture.append(w)
                else:
                    rest.append(w)
            eval_id = self.eval_id
        if rest:
            service.ingest_windows(rest, data_source="eval" if eval_id else "lab", scenario=eval_id)

    # ---- baseline capture ---------------------------------------------------
    def begin_capture(self) -> None:
        with self.lock:
            self.capture = []

    def end_capture(self) -> list:
        with self.lock:
            windows, self.capture = self.capture or [], None
        return windows

    # ---- reset --------------------------------------------------------------
    def reset(self) -> None:
        with self.lock:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            open(config.ACCESS_LOG, "w").close()
            self.offset, self.partial = 0, b""
            self.agg.clear()


collector = Collector()
