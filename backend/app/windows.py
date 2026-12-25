"""Turn parsed requests into per-IP time windows with numeric features."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta

from . import config

EPOCH = datetime(1970, 1, 1)


def epoch(dt: datetime) -> float:
    return (dt - EPOCH).total_seconds()


class WindowAggregator:
    def __init__(self, seconds: int = None):
        self.seconds = seconds or config.WINDOW_SECONDS
        self.buckets = defaultdict(list)

    def add(self, rec: dict) -> None:
        self.buckets[(rec["ip"], int(epoch(rec["ts"]) // self.seconds))].append(rec)

    def clear(self) -> None:
        self.buckets.clear()

    def pop_closed(self, now: datetime = None) -> list:
        """Return finished windows. With now=None every open window is returned."""
        cutoff = None if now is None else epoch(now)
        out = []
        for key in list(self.buckets):
            if cutoff is None or (key[1] + 1) * self.seconds <= cutoff:
                out.append(self._features(key, self.buckets.pop(key)))
        out.sort(key=lambda w: w["ts"])
        return out

    def _features(self, key, recs: list) -> dict:
        ip, index = key
        n = len(recs)
        start = EPOCH + timedelta(seconds=index * self.seconds)
        times = [epoch(r["ts"]) for r in recs]
        paths = Counter(r["path"] for r in recs)
        labels = Counter(r["label"] for r in recs if r["label"])
        label = labels.most_common(1)[0][0] if labels else None
        return {
            "ip": ip,
            "ts": start,
            "endpoint": paths.most_common(1)[0][0],
            "request_rate": round(n / self.seconds * 60, 1),
            "failed_logins": sum(1 for r in recs if r["status"] == 401),
            "session_duration": round(max(times) - min(times), 1),
            "unique_endpoints": len(paths),
            "bytes_transferred": float(sum(r["bytes"] for r in recs)),
            "login_attempts": sum(1 for r in recs if r["method"] == "POST" and "login" in r["path"].lower()),
            "hour_of_day": start.hour,
            "request_count": n,
            "blocked_requests": sum(1 for r in recs if r["status"] == 403),
            "lab_label": label,
            "is_attack": None if label is None else int(label not in ("normal", "baseline")),
        }
