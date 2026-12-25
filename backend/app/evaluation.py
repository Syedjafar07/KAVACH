"""Lab evaluation: a scripted battery of real traffic against the demo site, scored by Kavach.

Normal users browse the whole time. Nine attack runs are launched one after another
(brute force, DoS flood and directory scan, each at stealth, normal and aggressive speed).
Each traffic source carries a lab label in its user agent. The label is used only to score
the results afterwards, never by the detectors.

Windows are scored for three detectors: rules only, Isolation Forest only, and both.
The model was trained on a separate baseline recording, so this traffic is new to it.
"""

import json
import time
from datetime import datetime, timezone

from . import config, lab, ml
from . import database as db

ATTACKS = ["brute_force", "dos", "scan"]
INTENSITIES = ["stealth", "normal", "aggressive"]
RUN_SECONDS = 20
GAP_SECONDS = 4


def _metrics(rows: list, flag) -> dict:
    tp = sum(1 for r in rows if r["is_attack"] and flag(r))
    fp = sum(1 for r in rows if not r["is_attack"] and flag(r))
    fn = sum(1 for r in rows if r["is_attack"] and not flag(r))
    tn = sum(1 for r in rows if not r["is_attack"] and not flag(r))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def run_evaluation() -> None:
    from .collector import collector
    plan = [(k, i) for k in ATTACKS for i in INTENSITIES]
    total_seconds = 10 + len(plan) * (RUN_SECONDS + GAP_SECONDS) + 5
    eval_id = f"eval-{int(time.time())}"
    lab.set_job(kind="evaluation", running=True, progress=0.0, error=None, message="Starting the demo site...")
    try:
        if not lab.start_target()["up"]:
            raise RuntimeError("The demo site is not running.")
        if not ml.get_detector().available:
            raise RuntimeError("No baseline model yet. Record a baseline first.")
        collector.eval_id = eval_id
        users = lab.start_run("normal", "normal", total_seconds, label="normal")
        time.sleep(10)

        runs = []
        for n, (kind, intensity) in enumerate(plan, 1):
            lab.set_job(progress=round(n / (len(plan) + 1), 3),
                        message=f"Run {n} of {len(plan)}: {kind.replace('_', ' ')}, {intensity}")
            run = lab.start_run(kind, intensity, RUN_SECONDS, label=kind)
            lab.wait_for(run)
            runs.append({"kind": kind, "intensity": intensity, "ip": run.ip, "started": run.started})
            time.sleep(GAP_SECONDS)

        lab.set_job(progress=0.95, message="Scoring the results...")
        lab.wait_for(users)
        time.sleep(config.WINDOW_SECONDS + config.FLUSH_DELAY + 3)
        collector.eval_id = None
        _score(eval_id, runs)
        lab.set_job(running=False, progress=1.0, message="Evaluation finished.")
    except Exception as exc:
        collector.eval_id = None
        lab.set_job(running=False, error=str(exc), message="Evaluation failed.")


def _score(eval_id: str, runs: list) -> None:
    with db.get_conn() as conn:
        rows = db.rows_to_dicts(conn.execute(
            "SELECT * FROM events WHERE scenario=? AND is_attack IS NOT NULL", (eval_id,)).fetchall())

    for r in rows:
        r["by_rules"] = bool(r["rule_hits"])
        r["by_ml"] = bool(r["ml_flag"])
    methods = {
        "rules": _metrics(rows, lambda r: r["by_rules"]),
        "ml": _metrics(rows, lambda r: r["by_ml"]),
        "combined": _metrics(rows, lambda r: r["flagged"]),
    }

    run_results = []
    for run in runs:
        mine = [r for r in rows if r["ip"] == run["ip"] and r["is_attack"]]
        flagged = [r for r in mine if r["flagged"]]
        delay = None
        if flagged:
            first = min(db.from_iso(r["detected_at"]) for r in flagged)
            delay = round((first - datetime.fromtimestamp(run["started"], timezone.utc).replace(tzinfo=None)).total_seconds(), 1)
        run_results.append({
            "kind": run["kind"], "intensity": run["intensity"], "ip": run["ip"], "windows": len(mine),
            "caught": {"rules": any(r["by_rules"] for r in mine), "ml": any(r["by_ml"] for r in mine),
                       "combined": bool(flagged)},
            "seconds_to_detect": delay,
        })

    false_alarms = [{"ip": r["ip"], "caught_by": r["caught_by"], "reason": (r["reasons"] or [""])[0]}
                    for r in rows if not r["is_attack"] and r["flagged"]][:8]
    detector = ml.get_detector()
    result = {
        "generated_at": db.now_iso(),
        "run_seconds": RUN_SECONDS,
        "windows": {"normal": sum(1 for r in rows if not r["is_attack"]),
                    "attack": sum(1 for r in rows if r["is_attack"])},
        "methods": methods,
        "runs": run_results,
        "false_alarms": false_alarms,
        "model": {"baseline_windows": detector.training_windows, "contamination": detector.contamination,
                  "features": config.FEATURES},
        "rules": config.RULES,
        "note": "Real HTTP traffic from the Attack Lab scripts, scored with labels the detectors never see.",
    }
    config.EVAL_PATH.parent.mkdir(parents=True, exist_ok=True)
    config.EVAL_PATH.write_text(json.dumps(result, indent=2))
