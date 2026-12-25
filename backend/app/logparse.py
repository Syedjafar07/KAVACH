"""Parse web server access log lines (Apache / Nginx common and combined format).

    203.0.113.9 - - [12/Nov/2026:14:07:01 +0530] "POST /login HTTP/1.1" 401 82 "-" "Mozilla/5.0"

The same parser reads the demo site's live log and any real log file you upload.
"""

import re
from datetime import datetime, timedelta

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(.*?)" (\d{3}) (\S+)(?: "(.*?)" "(.*?)")?')
TIME = re.compile(r"(\d{1,2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-])(\d{2})(\d{2}))?")
LAB_LABEL = re.compile(r"kavach-lab/[\d.]+ \((\w+)\)")


def parse_time(text):
    """Return a naive UTC datetime, or None if the timestamp is not valid."""
    m = TIME.match(text)
    if not m:
        return None
    day, mon, year, hh, mm, ss, sign, oh, om = m.groups()
    if mon not in MONTHS:
        return None
    try:
        dt = datetime(int(year), MONTHS[mon], int(day), int(hh), int(mm), int(ss))
    except ValueError:
        return None
    if sign:
        offset = timedelta(hours=int(oh), minutes=int(om))
        dt = dt - offset if sign == "+" else dt + offset
    return dt


def parse_line(line):
    """Return a dict for one log line, or None when the line is not a log entry."""
    m = LINE.match(line.strip())
    if not m:
        return None
    ip, stamp, request, status, size, _referrer, agent = m.groups()
    ts = parse_time(stamp)
    if ts is None:
        return None
    parts = request.split()
    if len(parts) >= 2:
        method, path = parts[0], parts[1]
    elif len(parts) == 1 and parts[0].startswith("/"):
        method, path = "GET", parts[0]
    else:
        method, path = "-", "-"
    path = path.split("?", 1)[0] or "/"
    agent = agent or ""
    label = LAB_LABEL.search(agent)
    return {
        "ip": ip,
        "ts": ts,
        "method": method.upper(),
        "path": path[:200],
        "status": int(status),
        "bytes": int(size) if size.isdigit() else 0,
        "ua": agent[:200],
        "label": label.group(1) if label else None,   # only the lab sets this; used for scoring, never for detection
    }
