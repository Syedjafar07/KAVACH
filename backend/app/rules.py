"""Rule-based detection: fixed thresholds for well-known attack patterns."""

import pandas as pd

from .config import RULES

RULE_TYPES = {
    "R1": "BRUTE_FORCE",
    "R2": "DOS_FLOOD",
    "R3": "DIRECTORY_SCAN",
}


def evaluate_rules(e: dict) -> list:
    """Return the rules a single event triggers."""
    # "strength" is how far past its threshold the value is (value / threshold).
    # When several rules fire on one event, the strongest one decides the alert type.
    hits = []
    if e["failed_logins"] >= RULES["brute_force_failed_logins"]:
        hits.append({
            "rule": "R1", "type": "BRUTE_FORCE",
            "strength": round(e["failed_logins"] / RULES["brute_force_failed_logins"], 2),
            "reason": f"{e['failed_logins']} failed logins in one window "
                      f"(rule R1 fires at {RULES['brute_force_failed_logins']}+)",
        })
    if e["request_rate"] >= RULES["dos_request_rate"]:
        hits.append({
            "rule": "R2", "type": "DOS_FLOOD",
            "strength": round(e["request_rate"] / RULES["dos_request_rate"], 2),
            "reason": f"{e['request_rate']:.0f} requests/min "
                      f"(rule R2 fires at {RULES['dos_request_rate']}+)",
        })
    if e["unique_endpoints"] >= RULES["scan_unique_endpoints"]:
        hits.append({
            "rule": "R3", "type": "DIRECTORY_SCAN",
            "strength": round(e["unique_endpoints"] / RULES["scan_unique_endpoints"], 2),
            "reason": f"{e['unique_endpoints']} distinct endpoints probed "
                      f"(rule R3 fires at {RULES['scan_unique_endpoints']}+)",
        })
    return hits


def rule_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Vectorised version for evaluation: one boolean column per rule."""
    return pd.DataFrame({
        "R1": df["failed_logins"] >= RULES["brute_force_failed_logins"],
        "R2": df["request_rate"] >= RULES["dos_request_rate"],
        "R3": df["unique_endpoints"] >= RULES["scan_unique_endpoints"],
    })
