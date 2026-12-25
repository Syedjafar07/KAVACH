"""Isolation Forest detector, trained on real traffic windows recorded from the lab.

Isolation Forest is unsupervised. It learns what normal windows look like and flags
windows that are easy to isolate. The baseline is recorded from normal users browsing
the demo site (see Attack Lab), so the model is calibrated to that traffic.
Model setup follows IntelliGuard (MIT License, see THIRD_PARTY_LICENSE_IntelliGuard.txt).
"""

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from . import config


class MLDetector:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.contamination = None
        self.training_windows = 0

    @property
    def available(self) -> bool:
        return self.model is not None

    def train(self, df: pd.DataFrame, contamination: float = None) -> "MLDetector":
        contamination = config.CONTAMINATION if contamination is None else contamination
        X = df[config.FEATURES].values.astype(float)
        self.scaler = StandardScaler().fit(X)
        self.model = IsolationForest(
            n_estimators=config.N_ESTIMATORS,
            contamination=contamination,
            random_state=config.RANDOM_STATE,
            n_jobs=1,
        ).fit(self.scaler.transform(X))
        self.contamination = contamination
        self.training_windows = len(df)
        return self

    def save(self) -> None:
        config.MODEL_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, config.MODEL_PATH)
        joblib.dump(self.scaler, config.SCALER_PATH)

    def load(self) -> bool:
        if not (config.MODEL_PATH.exists() and config.SCALER_PATH.exists()):
            return False
        try:
            model = joblib.load(config.MODEL_PATH)
            scaler = joblib.load(config.SCALER_PATH)
            if getattr(model, "n_features_in_", None) != len(config.FEATURES):
                return False
            self.model, self.scaler = model, scaler
            self.contamination = getattr(model, "contamination", None)
            return True
        except Exception:
            return False

    def score(self, df: pd.DataFrame):
        """Return (scores, flags). Lower score means more unusual. Without a model nothing is flagged."""
        if not self.available:
            return np.zeros(len(df)), np.zeros(len(df), dtype=bool)
        X = self.scaler.transform(df[config.FEATURES].values.astype(float))
        return self.model.decision_function(X), self.model.predict(X) == -1

    def explain(self, e: dict, top_k: int = 3, min_z: float = 3.0) -> list:
        """Name the features that deviate most from the normal baseline."""
        x = np.array([e[f] for f in config.FEATURES], dtype=float)
        z = (x - self.scaler.mean_) / self.scaler.scale_
        reasons = []
        for idx in np.argsort(-np.abs(z))[:top_k]:
            if abs(z[idx]) >= min_z:
                name = config.FEATURES[idx]
                reasons.append(
                    f"{config.FEATURE_LABELS[name]} = {x[idx]:g}, {abs(z[idx]):.1f} standard "
                    f"deviations {'above' if z[idx] > 0 else 'below'} the normal baseline"
                )
        return reasons or ["Combination of features is unusual compared with the normal baseline"]


_detector = None


def get_detector() -> MLDetector:
    """Load the saved model, else train from the baseline recording, else stay untrained."""
    global _detector
    if _detector is None:
        det = MLDetector()
        if not det.load() and config.BASELINE_CSV.exists():
            try:
                det.train(pd.read_csv(config.BASELINE_CSV))
                det.save()
            except Exception:
                det = MLDetector()
        _detector = det
    return _detector


def retrain_from_windows(windows: list) -> MLDetector:
    """Train on freshly recorded normal windows and keep them as the new baseline."""
    df = pd.DataFrame(windows)[config.FEATURES]
    config.BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    df.to_csv(config.BASELINE_CSV, index=False)
    det = MLDetector().train(df)
    det.save()
    global _detector
    _detector = det
    return det


def reset_detector() -> None:
    global _detector
    _detector = None
