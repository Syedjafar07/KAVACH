"""Kavach tests. Run from the backend folder with: python -m pytest -q

These feed real Apache-format log lines through the same parser, windows, detectors and
incident logic the live system uses. They do not need the demo site to be running.
"""

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config, lab, ml, service  # noqa: E402
from app.logparse import parse_line  # noqa: E402
from app.windows import WindowAggregator  # noqa: E402

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
T0 = datetime(2026, 11, 12, 10, 0, 0)


def line(ip, offset, method, path, status, size, agent="Mozilla/5.0"):
    t = T0 + timedelta(seconds=offset)
    stamp = f"{t.day:02d}/{MONTHS[t.month - 1]}/{t.year}:{t:%H:%M:%S} +0000"
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def brute_force_log() -> str:
    rows = [line("198.51.100.9", i * 0.25 // 1, "POST", "/login", 401, 64, "python-requests/2.31") for i in range(40)]
    for n in range(6):
        rows.append(line(f"10.20.1.{n + 10}", n * 3, "GET", "/dashboard", 200, 18000))
    return "\n".join(rows)


def window(ip, **kw):
    base = dict(ip=ip, ts=T0, endpoint="/login", request_rate=240.0, failed_logins=30, session_duration=9.0,
                unique_endpoints=1, bytes_transferred=2000.0, login_attempts=30, hour_of_day=10,
                request_count=40, blocked_requests=0, lab_label=None, is_attack=None)
    base.update(kw)
    return base


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(config, "ACCESS_LOG", tmp_path / "access.log")
    monkeypatch.setattr(config, "EVAL_PATH", tmp_path / "eval.json")
    monkeypatch.setattr(config, "MODEL_DIR", tmp_path / "models")
    monkeypatch.setattr(config, "MODEL_PATH", tmp_path / "models" / "m.joblib")
    monkeypatch.setattr(config, "SCALER_PATH", tmp_path / "models" / "s.joblib")
    monkeypatch.setattr(lab, "push_block", lambda ip, blocked: True)
    monkeypatch.setattr(lab, "clear_target_blocks", lambda: None)
    service.SETTINGS["auto_contain"] = False
    ml.reset_detector()
    from app.main import app
    with TestClient(app) as c:
        yield c
    ml.reset_detector()


def upload(client, text, name="t.log"):
    return client.post(f"/api/logs/upload?name={name}", content=text.encode(),
                       headers={"content-type": "text/plain"})


def test_parser_reads_combined_and_common_log_lines():
    rec = parse_line('203.0.113.9 - - [12/Nov/2026:14:07:01 +0530] "POST /login?x=1 HTTP/1.1" 401 82 "-" '
                     '"kavach-lab/1.0 (brute_force)"')
    assert (rec["ip"], rec["method"], rec["path"], rec["status"], rec["bytes"]) == ("203.0.113.9", "POST", "/login", 401, 82)
    assert rec["ts"] == datetime(2026, 11, 12, 8, 37, 1)          # +0530 converted to UTC
    assert rec["label"] == "brute_force"
    nasa = parse_line('199.72.81.55 - - [01/Jul/1995:00:00:01 -0400] "GET /history/apollo/ HTTP/1.0" 200 6245')
    assert nasa["path"] == "/history/apollo/" and nasa["label"] is None
    assert parse_line("not a log line") is None


def test_window_features_are_computed_from_requests():
    agg = WindowAggregator(10)
    for i in range(10):
        agg.add(parse_line(line("1.2.3.4", i, "POST", "/login", 401, 50)))
    agg.add(parse_line(line("1.2.3.4", 5, "GET", "/home", 200, 1000)))
    (w,) = agg.pop_closed(None)
    assert w["request_count"] == 11 and w["failed_logins"] == 10 and w["login_attempts"] == 10
    assert w["unique_endpoints"] == 2 and w["bytes_transferred"] == 1500.0
    assert w["request_rate"] == round(11 / 10 * 60, 1)


def test_log_upload_finds_the_brute_force_and_not_the_normal_users(client):
    result = upload(client, brute_force_log()).json()
    assert result["lines_parsed"] == 46 and result["new_incidents"] >= 1
    incidents = client.get("/api/incidents").json()
    assert [i["ip"] for i in incidents] == ["198.51.100.9"]
    assert incidents[0]["incident_type"] == "BRUTE_FORCE"
    assert incidents[0]["severity"] in ("MEDIUM", "HIGH")


def test_upload_rejects_text_that_is_not_a_log(client):
    assert upload(client, "hello\nworld\n").status_code == 422


def test_response_workflow_follows_the_order_and_blocks_for_real(client):
    upload(client, brute_force_log())
    iid = client.get("/api/incidents").json()[0]["id"]

    assert client.post(f"/api/incidents/{iid}/recover").status_code == 409      # not contained yet
    assert client.post(f"/api/incidents/{iid}/eradicate").status_code == 409

    inv = client.post(f"/api/incidents/{iid}/investigate").json()
    assert inv["status"] == "INVESTIGATING" and inv["next_steps"] == ["contain"]
    assert any(a["effect"] == "analysis" for a in inv["actions"])

    contained = client.post(f"/api/incidents/{iid}/contain").json()
    assert contained["status"] == "CONTAINED"
    block = next(a for a in contained["actions"] if a["action"] == "BLOCK_IP")
    assert block["effect"] == "live"
    assert len(client.get("/api/blocked-ips").json()) == 1
    assert client.post(f"/api/incidents/{iid}/contain").status_code == 409      # not twice

    assert client.post(f"/api/incidents/{iid}/eradicate").json()["status"] == "ERADICATED"
    assert client.post(f"/api/incidents/{iid}/recover").json()["status"] == "RECOVERED"
    assert client.get("/api/blocked-ips").json()[0]["released_at"] is not None
    noted = client.post(f"/api/incidents/{iid}/notes", json={"text": "Checked with the admin."}).json()
    assert any(a["action"] == "NOTE" for a in noted["actions"])
    assert client.post(f"/api/incidents/{iid}/close").json()["status"] == "CLOSED"
    assert client.post(f"/api/incidents/{iid}/close").status_code == 409

    report = client.get(f"/api/incidents/{iid}/report").text
    assert "Brute force from 198.51.100.9" in report and "Response log" in report


def test_requests_turned_away_after_containment_are_counted_not_alerted(client):
    service.ingest_windows([window("198.51.100.9")], data_source="lab")
    iid = client.get("/api/incidents").json()[0]["id"]
    client.post(f"/api/incidents/{iid}/contain")
    before = client.get(f"/api/incidents/{iid}").json()["alert_count"]
    service.ingest_windows([window("198.51.100.9", failed_logins=0, request_count=40, blocked_requests=40)],
                           data_source="lab")
    after = client.get(f"/api/incidents/{iid}").json()
    assert after["alert_count"] == before and after["blocked_requests"] == 40


def test_auto_response_contains_high_severity_incidents_only_when_switched_on(client):
    assert client.post("/api/settings", json={"auto_contain": True}).json()["auto_contain"] is True
    flood = [window("203.0.113.5", ts=T0 + timedelta(seconds=10 * k), request_rate=4000.0, failed_logins=0,
                    login_attempts=0, request_count=660, unique_endpoints=5, endpoint="/") for k in range(6)]
    service.ingest_windows(flood, data_source="lab")
    incident = client.get("/api/incidents").json()[0]
    assert incident["incident_type"] == "DOS_FLOOD" and incident["status"] == "CONTAINED" and incident["auto"] == 1


def test_lab_labels_are_scored_but_never_used_by_the_detectors(client):
    service.ingest_windows([window("10.20.1.20", failed_logins=0, request_rate=12.0, login_attempts=0,
                                   request_count=2, unique_endpoints=2, bytes_transferred=20000.0,
                                   lab_label="normal", is_attack=0),
                            window("198.51.100.7", lab_label="brute_force", is_attack=1)], data_source="lab")
    live = client.get("/api/stats").json()["live_detection"]
    assert live["tp"] == 1 and live["fp"] == 0


def test_stats_reset_and_unknown_incident(client):
    upload(client, brute_force_log())
    assert client.get("/api/stats").json()["totals"]["incidents"] == 1
    client.post("/api/reset")
    assert client.get("/api/stats").json()["totals"]["incidents"] == 0
    assert client.get("/api/incidents/999").status_code == 404
