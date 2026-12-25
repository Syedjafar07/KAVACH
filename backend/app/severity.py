"""Severity-based prioritisation.

Each incident gets a 0-100 score built from four parts, so the reason for a rating
can always be shown:

  type risk         up to 25   how dangerous this kind of incident is
  alert volume      up to 30   how many alert windows it has (6 windows, one minute, is the maximum)
  how unusual       up to 20   how far the worst window sits from normal behaviour
  impact            up to 25   size of the effect (failed logins, request rate, pages probed)

Bands: HIGH >= 60, MEDIUM >= 35, otherwise LOW.
"""

from . import config

TYPE_RISK = {"DOS_FLOOD": 25, "BRUTE_FORCE": 22, "DIRECTORY_SCAN": 15, "ANOMALY": 8}


def band(score: float) -> str:
    if score >= config.SEVERITY_HIGH_MIN:
        return "HIGH"
    if score >= config.SEVERITY_MEDIUM_MIN:
        return "MEDIUM"
    return "LOW"


def score_incident(incident_type: str, events: list) -> dict:
    type_risk = TYPE_RISK.get(incident_type, 8)
    frequency = min(len(events), 6) / 6 * 30

    # Strong anomalies from the Isolation Forest bottom out near -0.15.
    worst = min(e["ml_score"] for e in events)
    strength = min(max(-worst / 0.15, 0.0), 1.0) * 20

    if incident_type == "BRUTE_FORCE":
        impact = min(1.0, sum(e["failed_logins"] for e in events) / 150) * 25
    elif incident_type == "DOS_FLOOD":
        impact = min(1.0, max(e["request_rate"] for e in events) / 2000) * 25
    elif incident_type == "DIRECTORY_SCAN":
        impact = min(1.0, max(e["unique_endpoints"] for e in events) / 30) * 25
    else:
        impact = 5.0

    total = round(type_risk + frequency + strength + impact, 1)
    return {
        "score": total,
        "severity": band(total),
        "breakdown": {
            "type_risk": round(type_risk, 1),
            "frequency": round(frequency, 1),
            "anomaly_strength": round(strength, 1),
            "impact": round(impact, 1),
        },
    }
