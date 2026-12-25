"""Incident response workflow, driven by the analyst one step at a time.

    DETECTED -> (INVESTIGATING) -> CONTAINED -> ERADICATED -> RECOVERED -> CLOSED

Investigate is optional and can be skipped. Every step writes to the action log, and each
logged action says what it really did:
  live      changed the running demo site (blocking or unblocking an IP: the site answers 403)
  analysis  computed from the real request log (counts, status codes, top paths)
  recorded  written to the case file only (for example "reset passwords"); nothing else changed
"""

from datetime import timedelta

from . import config
from . import database as db
from . import lab

PHASES = ["investigate", "contain", "eradicate", "recover", "close"]

ALLOWED_FROM = {
    "investigate": {"DETECTED"},
    "contain": {"DETECTED", "INVESTIGATING"},
    "eradicate": {"CONTAINED"},
    "recover": {"ERADICATED"},
    "close": {"RECOVERED"},
}
STATUS_AFTER = {
    "investigate": "INVESTIGATING", "contain": "CONTAINED", "eradicate": "ERADICATED",
    "recover": "RECOVERED", "close": "CLOSED",
}
ACTIVE_STATUSES = ("DETECTED", "INVESTIGATING", "CONTAINED", "ERADICATED")

BLOCKING_TYPES = {"BRUTE_FORCE", "DOS_FLOOD", "DIRECTORY_SCAN"}

PLAYBOOKS = {
    "BRUTE_FORCE": {
        "summary": "Repeated failed logins from one source",
        "investigate": [("REVIEW", "Count the failed logins and see which accounts were targeted"),
                        ("CHECK", "Check whether any login from this source succeeded")],
        "contain": [("BLOCK_IP", "Block {ip} at the demo site's gateway"),
                    ("LOCK_ACCOUNTS", "Temporarily lock the accounts targeted by the failed logins"),
                    ("RATE_LIMIT", "Turn on login rate limiting and CAPTCHA for /login")],
        "eradicate": [("RESET_CREDENTIALS", "Force a password reset for the targeted accounts"),
                      ("REVOKE_SESSIONS", "Revoke active sessions for those accounts")],
        "recover": [("RELEASE_BLOCK", "Release the temporary block on {ip}"),
                    ("VERIFY", "Confirm normal users can sign in again"),
                    ("HARDEN", "Require multi-factor authentication for affected accounts")],
    },
    "DOS_FLOOD": {
        "summary": "Request flood from one source",
        "investigate": [("REVIEW", "Measure the request rate and the pages being hit"),
                        ("CHECK", "Check response times for real users during the flood")],
        "contain": [("BLOCK_IP", "Block {ip} at the demo site's gateway"),
                    ("RATE_LIMIT", "Apply per-IP rate limits on public pages"),
                    ("FILTER_TRAFFIC", "Route traffic through DDoS filtering")],
        "eradicate": [("CACHE", "Cache or simplify the pages that were hit hardest"),
                      ("SCALE", "Add capacity or autoscaling for traffic spikes")],
        "recover": [("RELEASE_BLOCK", "Release the temporary block on {ip}"),
                    ("VERIFY", "Confirm latency and error rates are back to normal"),
                    ("TUNE", "Tune rate-limit thresholds using this incident's traffic")],
    },
    "DIRECTORY_SCAN": {
        "summary": "One source probing many hidden paths",
        "investigate": [("REVIEW", "List the paths that were probed and which ones exist"),
                        ("CHECK", "Check whether any sensitive path returned content")],
        "contain": [("BLOCK_IP", "Block {ip} at the demo site's gateway"),
                    ("RESTRICT_PATHS", "Restrict access to admin and configuration paths")],
        "eradicate": [("REMOVE_EXPOSED", "Remove or protect any path the scanner could reach"),
                      ("REVIEW_CONFIG", "Review server configuration for leaked files")],
        "recover": [("RELEASE_BLOCK", "Release the temporary block on {ip}"),
                    ("AUDIT", "Audit exposed endpoints and remove ones nobody uses")],
    },
    "ANOMALY": {
        "summary": "Unusual activity that matches no known attack rule",
        "investigate": [("REVIEW", "Review the unusual windows and compare them with normal traffic"),
                        ("CHECK", "Decide whether this is an attacker or just an unusual user")],
        "contain": [("MONITOR", "Place {ip} under enhanced monitoring"),
                    ("RATE_LIMIT", "Apply a conservative rate limit to {ip}")],
        "eradicate": [("INVESTIGATE_ACCOUNT", "Review the sessions with the account owner")],
        "recover": [("VERIFY", "Confirm the activity has stopped or is explained")],
    },
}

CLOSE_STEPS = [("REPORT", "Write the incident report"), ("LESSONS", "Record what would have prevented or caught this sooner")]


def recommended(incident_type: str, ip: str) -> dict:
    book = PLAYBOOKS.get(incident_type, PLAYBOOKS["ANOMALY"])

    def fill(steps):
        return [{"action": a, "detail": d.format(ip=ip)} for a, d in steps]

    return {
        "summary": book["summary"],
        "phases": {p: fill(book[p]) for p in ("investigate", "contain", "eradicate", "recover")}
        | {"close": fill(CLOSE_STEPS)},
    }


def _log(conn, incident_id, phase, action, detail, effect="recorded", ts=None):
    conn.execute(
        "INSERT INTO actions (incident_id, ts, phase, action, detail, effect) VALUES (?,?,?,?,?,?)",
        (incident_id, ts or db.now_iso(), phase.upper(), action, detail, effect),
    )


def _investigate(conn, incident: dict, ts: str) -> None:
    iid, ip = incident["id"], incident["ip"]
    events = conn.execute(
        "SELECT request_count, failed_logins, request_rate, unique_endpoints, bytes_transferred "
        "FROM events WHERE incident_id=?", (iid,)).fetchall()
    total = sum(e["request_count"] or 0 for e in events)
    failed = sum(e["failed_logins"] or 0 for e in events)
    peak = max((e["request_rate"] or 0 for e in events), default=0)
    kb = sum(e["bytes_transferred"] or 0 for e in events) / 1024
    _log(conn, iid, "investigate", "REQUEST_SUMMARY",
         f"{ip} sent {total} requests in {len(events)} alert windows (peak {peak:.0f} requests/min, "
         f"{failed} failed logins, {kb:.0f} KB sent back)", "analysis", ts)

    lo = incident["first_seen"]
    hi = db.to_iso(db.from_iso(incident["last_seen"]) + timedelta(seconds=config.WINDOW_SECONDS))
    codes = conn.execute(
        "SELECT status, COUNT(*) n FROM requests WHERE ip=? AND ts>=? AND ts<=? GROUP BY status ORDER BY n DESC",
        (ip, lo, hi)).fetchall()
    if codes:
        _log(conn, iid, "investigate", "STATUS_CODES",
             "Responses: " + ", ".join(f"{c['status']} x {c['n']}" for c in codes[:5]), "analysis", ts)
    paths = conn.execute(
        "SELECT path, COUNT(*) n FROM requests WHERE ip=? AND ts>=? AND ts<=? GROUP BY path ORDER BY n DESC LIMIT 4",
        (ip, lo, hi)).fetchall()
    if paths:
        _log(conn, iid, "investigate", "TOP_PATHS",
             "Most requested: " + ", ".join(f"{p['path']} ({p['n']})" for p in paths), "analysis", ts)


def run_phase(conn, incident: dict, phase: str, auto: bool = False) -> None:
    """Run one workflow step. Raises ValueError when the step is not allowed from the current status."""
    if phase not in PHASES:
        raise ValueError(f"Unknown step: {phase}")
    if incident["status"] not in ALLOWED_FROM[phase]:
        raise ValueError(f"Cannot {phase} an incident that is {incident['status'].lower()}")

    iid, ip, itype = incident["id"], incident["ip"], incident["incident_type"]
    ts = db.now_iso()
    steps = recommended(itype, ip)["phases"][phase]

    if phase == "investigate":
        _investigate(conn, incident, ts)
    else:
        for step in steps:
            effect = "recorded"
            detail = step["detail"]
            if step["action"] == "BLOCK_IP":
                enforced = lab.push_block(ip, True)
                conn.execute("INSERT INTO blocked_ips (ip, incident_id, blocked_at, enforced) VALUES (?,?,?,?)",
                             (ip, iid, ts, int(enforced)))
                effect = "live" if enforced else "recorded"
                if not enforced:
                    detail += " (demo site is not running, so this was only recorded)"
            elif step["action"] == "RELEASE_BLOCK":
                enforced = lab.push_block(ip, False)
                conn.execute("UPDATE blocked_ips SET released_at=? WHERE incident_id=? AND released_at IS NULL",
                             (ts, iid))
                effect = "live" if enforced else "recorded"
            if auto and step["action"] == "BLOCK_IP":
                detail += " (auto-response)"
            _log(conn, iid, phase, step["action"], detail, effect, ts)

    conn.execute("UPDATE incidents SET status=?, updated_at=?, auto=? WHERE id=?",
                 (STATUS_AFTER[phase], ts, int(auto or incident.get("auto", 0)), iid))
