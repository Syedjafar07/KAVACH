"""Detection pipeline: rules + machine learning, combined with OR.

A window becomes an alert when either detector flags it.
  RULE      a fixed rule fired, the model saw nothing unusual
  ML        the model flagged it and no known rule matched
  RULE+ML   both agree
If a rule fired, the alert takes the type of the rule that is furthest past its threshold.
If only the model flagged it, the alert is an ANOMALY: unusual, but not a known attack pattern.
"""

import pandas as pd

from .rules import evaluate_rules


def analyze_events(events: list, detector, use_ml: bool = True) -> list:
    """Score a batch of windows and return them with detection fields added."""
    if not events:
        return []
    ml_on = bool(use_ml and detector is not None and detector.available)
    if ml_on:
        scores, flags = detector.score(pd.DataFrame(events))
    else:
        scores, flags = [0.0] * len(events), [False] * len(events)

    analyzed = []
    for e, score, ml_flag in zip(events, scores, flags):
        hits = evaluate_rules(e)
        ml_flag = bool(ml_flag)
        reasons = [h["reason"] for h in hits]
        if hits:
            alert_type = max(hits, key=lambda h: h["strength"])["type"]
            caught_by = "RULE+ML" if ml_flag else "RULE"
        elif ml_flag:
            alert_type, caught_by = "ANOMALY", "ML"
        else:
            alert_type = caught_by = None
        if ml_flag:
            reasons += detector.explain(e)
        analyzed.append({
            **e,
            "ml_score": round(float(score), 4),
            "ml_flag": ml_flag,
            "rule_hits": hits,
            "flagged": bool(hits) or ml_flag,
            "alert_type": alert_type,
            "caught_by": caught_by,
            "reasons": reasons,
        })
    return analyzed
