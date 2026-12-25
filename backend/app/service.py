"""Application logic: analyse windows, group alerts into incidents, run responses, report."""

import json
from collections import Counter
from datetime import timedelta

from . import config, lab, ml, response, severity
from . import database as db
from .detection import analyze_events
from .logparse import parse_line
from .windows import WindowAggregator

SETTINGS = {"auto_contain": False}
TYPE_PRIORITY = ["DOS_FLOOD", "BRUTE_FORCE", "DIRECTORY_SCAN", "ANOMALY"]
TYPE_NAME = {"BRUTE_FORCE": "Brute force", "DOS_FLOOD": "DoS flood", "DIRECTORY_SCAN": "Directory scan",
             "ANOMALY": "Unclassified anomaly"}


# ---- ingesting analysed windows --------------------------------------------

def ingest_windows(windows: list, data_source: str = "lab", scenario: str = None,
                   use_ml: bool = True, source_tag: str = None) -> dict:
    """Analyse windows, store them, and group alerts into incidents."""
    if not windows:
        return {"windows": 0, "alerts": 0, "new_incidents": 0, "updated_incidents": 0, "incident_ids": []}
    tag = source_tag or data_source
    detector = ml.get_detector()

    live = []
    with db.get_conn() as conn:
        for w in windows:
            n = w["request_count"]
            if data_source == "lab" and w["blocked_requests"]:
                # requests Kavach's containment turned away: count them on the contained incident
                conn.execute(
                    "UPDATE incidents SET blocked_requests = blocked_requests + ? "
                    "WHERE ip=? AND status IN ('CONTAINED','ERADICATED')", (w["blocked_requests"], w["ip"]))
                if w["blocked_requests"] / n >= 0.9:
                    continue          # the attacker is already contained: not a new alert
            live.append(w)

    analyzed = analyze_events(live, detector, use_ml)
    created, touched = set(), set()
    with db.get_conn() as conn:
        for e in analyzed:
            cur = conn.execute(
                "INSERT INTO events (ts, ip, endpoint, request_rate, failed_logins, session_duration, "
                "unique_endpoints, bytes_transferred, login_attempts, hour_of_day, request_count, "
                "blocked_requests, lab_label, is_attack, scenario, data_source, flagged, alert_type, "
                "caught_by, ml_score, ml_flag, rule_hits, reasons, detected_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (db.to_iso(e["ts"]), e["ip"], e["endpoint"], e["request_rate"], e["failed_logins"],
                 e["session_duration"], e["unique_endpoints"], e["bytes_transferred"], e["login_attempts"],
                 e["hour_of_day"], e["request_count"], e["blocked_requests"], e["lab_label"], e["is_attack"],
                 scenario, data_source, int(e["flagged"]), e["alert_type"], e["caught_by"], e["ml_score"],
                 int(e["ml_flag"]), json.dumps(e["rule_hits"]), json.dumps(e["reasons"]), db.now_iso()),
            )
            if e["flagged"] and data_source != "eval":
                incident_id, is_new = _attach_alert(conn, cur.lastrowid, e, tag)
                touched.add(incident_id)
                if is_new:
                    created.add(incident_id)
        for incident_id in touched:
            _refresh_incident(conn, incident_id)
        if SETTINGS["auto_contain"] and data_source == "lab":
            for incident_id in touched:
                inc = db.row_to_dict(conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone())
                if (inc["status"] == "DETECTED" and inc["severity"] == "HIGH"
                        and inc["incident_type"] in response.BLOCKING_TYPES):
                    response.run_phase(conn, inc, "contain", auto=True)

    return {
        "windows": len(analyzed),
        "alerts": sum(1 for e in analyzed if e["flagged"]),
        "new_incidents": len(created),
        "updated_incidents": len(touched - created),
        "incident_ids": sorted(touched),
    }


def _attach_alert(conn, event_id: int, e: dict, tag: str):
    """Join an alert to an open incident from the same IP, or start a new one."""
    window = timedelta(seconds=config.CORRELATION_WINDOW_SECONDS)
    marks = ",".join("?" * len(response.ACTIVE_STATUSES))
    candidates = conn.execute(
        f"SELECT id, first_seen, last_seen FROM incidents WHERE ip=? AND status IN ({marks}) "
        "ORDER BY last_seen DESC", (e["ip"], *response.ACTIVE_STATUSES)).fetchall()
    for c in candidates:
        if db.from_iso(c["first_seen"]) - window <= e["ts"] <= db.from_iso(c["last_seen"]) + window:
            conn.execute("UPDATE events SET incident_id=? WHERE id=?", (c["id"], event_id))
            return c["id"], False
    ts, now = db.to_iso(e["ts"]), db.now_iso()
    cur = conn.execute(
        "INSERT INTO incidents (ip, incident_type, severity, severity_score, alert_count, first_seen, "
        "last_seen, status, data_source, created_at, updated_at) VALUES (?,?,'LOW',0,0,?,?,'DETECTED',?,?,?)",
        (e["ip"], e["alert_type"], ts, ts, tag, now, now))
    conn.execute("UPDATE events SET incident_id=? WHERE id=?", (cur.lastrowid, event_id))
    return cur.lastrowid, True


def _decide_type(events: list) -> str:
    """The most frequent typed alert wins; plain anomalies only count if nothing else fired."""
    typed = [e["alert_type"] for e in events if e["alert_type"] != "ANOMALY"]
    counts = Counter(typed or ["ANOMALY"])
    top = max(counts.values())
    return min((t for t in counts if counts[t] == top), key=TYPE_PRIORITY.index)


def _refresh_incident(conn, incident_id: int) -> None:
    events = db.rows_to_dicts(conn.execute(
        "SELECT * FROM events WHERE incident_id=? ORDER BY ts", (incident_id,)).fetchall())
    incident_type = _decide_type(events)
    sev = severity.score_incident(incident_type, events)
    conn.execute(
        "UPDATE incidents SET incident_type=?, severity=?, severity_score=?, score_breakdown=?, "
        "alert_count=?, first_seen=?, last_seen=?, updated_at=? WHERE id=?",
        (incident_type, sev["severity"], sev["score"], json.dumps(sev["breakdown"]), len(events),
         events[0]["ts"], events[-1]["ts"], db.now_iso(), incident_id))


# ---- uploaded log files ------------------------------------------------------

def analyze_log_text(text: str, name: str, use_ml: bool = True) -> dict:
    agg, parsed, skipped = WindowAggregator(), 0, 0
    first = last = None
    for line in text.splitlines():
        if not line.strip():
            continue
        rec = parse_line(line)
        if rec is None:
            skipped += 1
            continue
        parsed += 1
        agg.add(rec)
        first = rec["ts"] if first is None or rec["ts"] < first else first
        last = rec["ts"] if last is None or rec["ts"] > last else last
    windows = agg.pop_closed(None)
    result = ingest_windows(windows, data_source="upload", scenario=name[:80], use_ml=use_ml,
                            source_tag=f"upload:{name[:60]}")
    result.update({
        "name": name, "lines_read": parsed + skipped, "lines_parsed": parsed, "lines_skipped": skipped,
        "ips": len({w["ip"] for w in windows}),
        "from": db.to_iso(first) if first else None, "to": db.to_iso(last) if last else None,
        "ml_used": bool(use_ml and ml.get_detector().available),
    })
    return result


# ---- queries -------------------------------------------------------------------

def list_incidents() -> list:
    with db.get_conn() as conn:
        return db.rows_to_dicts(conn.execute(
            "SELECT * FROM incidents ORDER BY last_seen DESC, id DESC").fetchall())


def get_incident(incident_id: int):
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            return None
        inc = db.row_to_dict(row)
        inc["events"] = db.rows_to_dicts(conn.execute(
            "SELECT * FROM events WHERE incident_id=? ORDER BY ts", (incident_id,)).fetchall())
        inc["actions"] = db.rows_to_dicts(conn.execute(
            "SELECT * FROM actions WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall())
    book = response.recommended(inc["incident_type"], inc["ip"])
    inc["playbook"] = book
    inc["next_steps"] = [p for p in response.PHASES if inc["status"] in response.ALLOWED_FROM[p]]
    return inc


def advance(incident_id: int, phase: str):
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            return None
        response.run_phase(conn, db.row_to_dict(row), phase)
    return get_incident(incident_id)


def add_note(incident_id: int, text: str):
    text = text.strip()[:500]
    if not text:
        raise ValueError("Write a note first")
    with db.get_conn() as conn:
        if conn.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
            return None
        response._log(conn, incident_id, "NOTE", "NOTE", text, "recorded")
    return get_incident(incident_id)


def list_blocked_ips() -> list:
    with db.get_conn() as conn:
        return db.rows_to_dicts(conn.execute(
            "SELECT b.*, i.incident_type, i.blocked_requests, i.severity "
            "FROM blocked_ips b LEFT JOIN incidents i ON i.id = b.incident_id ORDER BY b.id DESC").fetchall())


def release_block(ip: str) -> int:
    enforced = lab.push_block(ip, False)
    ts = db.now_iso()
    with db.get_conn() as conn:
        rows = conn.execute("SELECT id, incident_id FROM blocked_ips WHERE ip=? AND released_at IS NULL",
                            (ip,)).fetchall()
        for r in rows:
            conn.execute("UPDATE blocked_ips SET released_at=? WHERE id=?", (ts, r["id"]))
            if r["incident_id"]:
                response._log(conn, r["incident_id"], "NOTE", "RELEASE_BLOCK",
                              f"Block on {ip} released manually from the Firewall page", "live" if enforced else "recorded", ts)
    return len(rows)


def get_stats() -> dict:
    with db.get_conn() as conn:
        incidents = db.rows_to_dicts(conn.execute("SELECT * FROM incidents").fetchall())
        total_requests = conn.execute("SELECT COALESCE(MAX(id), 0) n FROM requests").fetchone()["n"]
        windows = conn.execute("SELECT COUNT(*) n FROM events WHERE data_source != 'eval'").fetchone()["n"]
        alerts = conn.execute("SELECT COUNT(*) n FROM events WHERE data_source != 'eval' AND flagged=1").fetchone()["n"]
        labelled = conn.execute(
            "SELECT flagged, is_attack FROM events WHERE data_source='lab' AND is_attack IS NOT NULL").fetchall()
        blocks = conn.execute("SELECT COUNT(*) n FROM blocked_ips WHERE released_at IS NULL").fetchone()["n"]

    tp = sum(1 for e in labelled if e["flagged"] and e["is_attack"])
    fp = sum(1 for e in labelled if e["flagged"] and not e["is_attack"])
    fn = sum(1 for e in labelled if not e["flagged"] and e["is_attack"])
    tn = sum(1 for e in labelled if not e["flagged"] and not e["is_attack"])

    def ratio(a, b):
        return round(a / b, 4) if b else None

    detector = ml.get_detector()
    return {
        "totals": {
            "requests": total_requests, "windows": windows, "alerts": alerts,
            "incidents": len(incidents),
            "active_incidents": sum(1 for i in incidents if i["status"] in response.ACTIVE_STATUSES),
            "blocked_requests": sum(i["blocked_requests"] for i in incidents),
            "active_blocks": blocks,
        },
        "by_severity": {s: sum(1 for i in incidents if i["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")},
        "by_type": dict(Counter(i["incident_type"] for i in incidents)),
        "by_status": {s: sum(1 for i in incidents if i["status"] == s) for s in
                      ("DETECTED", "INVESTIGATING", "CONTAINED", "ERADICATED", "RECOVERED", "CLOSED")},
        "live_detection": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp),
                           "recall": ratio(tp, tp + fn), "false_positive_rate": ratio(fp, fp + tn)},
        "model": {"available": detector.available, "windows": detector.training_windows,
                  "contamination": detector.contamination},
        "settings": dict(SETTINGS),
    }


def live_view() -> dict:
    """Per-second request counts for the last minute plus the newest requests."""
    now = db.utcnow()
    with db.get_conn() as conn:
        series = conn.execute(
            "SELECT substr(ts,1,19) s, COUNT(*) total, "
            "SUM(CASE WHEN status IN (401,404) THEN 1 ELSE 0 END) bad, "
            "SUM(CASE WHEN status=403 THEN 1 ELSE 0 END) blocked "
            "FROM requests WHERE ts >= ? GROUP BY s ORDER BY s", (db.to_iso(now - timedelta(seconds=60)),)).fetchall()
        recent = db.rows_to_dicts(conn.execute("SELECT * FROM requests ORDER BY id DESC LIMIT 40").fetchall())
    last5 = sum(r["total"] for r in series if r["s"] >= db.to_iso(now - timedelta(seconds=5))[:19])
    return {
        "now": db.to_iso(now),
        "series": [{"t": r["s"] + "Z", "total": r["total"], "bad": r["bad"], "blocked": r["blocked"]} for r in series],
        "recent": recent,
        "rps": round(last5 / 5, 1),
    }


# ---- report ----------------------------------------------------------------------

def report_markdown(incident_id: int):
    inc = get_incident(incident_id)
    if inc is None:
        return None
    name = TYPE_NAME.get(inc["incident_type"], inc["incident_type"])
    b = inc.get("score_breakdown") or {}
    lines = [
        f"# Incident #{inc['id']}: {name} from {inc['ip']}", "",
        "Generated by Kavach.", "",
        "## Summary", "",
        f"- Severity: **{inc['severity'].title()}** ({inc['severity_score']:.0f} of 100)",
        f"- Status: {inc['status'].title()}",
        f"- First seen: {inc['first_seen']}",
        f"- Last seen: {inc['last_seen']}",
        f"- Alert windows: {inc['alert_count']}",
        f"- Requests turned away after containment: {inc['blocked_requests']}",
        f"- Data source: {inc['data_source']}", "",
        "## Why it was flagged", "",
    ]
    reasons = []
    for e in inc["events"]:
        for r in e["reasons"]:
            if r not in reasons:
                reasons.append(r)
    lines += [f"- {r}" for r in reasons[:8]] or ["- No detail recorded"]
    lines += ["", "## How the severity score was built", "",
              "| Part | Points |", "|---|---|",
              f"| Attack type risk | {b.get('type_risk', 0)} of 25 |",
              f"| Alert volume | {b.get('frequency', 0)} of 30 |",
              f"| How unusual | {b.get('anomaly_strength', 0)} of 20 |",
              f"| Impact | {b.get('impact', 0)} of 25 |", "",
              "## Response log", ""]
    effect = {"live": "applied to the demo site", "analysis": "from log data", "recorded": "recorded only"}
    if inc["actions"]:
        lines += [f"- {a['ts']} [{a['phase'].title()}] {a['detail']} ({effect.get(a['effect'], a['effect'])})"
                  for a in inc["actions"]]
    else:
        lines.append("- No response steps have been run yet.")
    lines += ["", "## Evidence (alert windows)", "",
              "| Window start | Pages | Requests | Req/min | Failed logins | Caught by |", "|---|---|---|---|---|---|"]
    lines += [f"| {e['ts']} | {e['unique_endpoints']} | {e['request_count']} | {e['request_rate']:.0f} | "
              f"{e['failed_logins']} | {e['caught_by']} |" for e in inc["events"]]
    return "\n".join(lines) + "\n"


# ---- reset -----------------------------------------------------------------------

def reset_all() -> None:
    from .collector import collector
    lab.stop_all()
    db.reset_db()
    collector.reset()
    lab.clear_target_blocks()
