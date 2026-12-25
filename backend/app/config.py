"""Kavach configuration: paths, detection thresholds, lab settings."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
BASELINE_DIR = BASE_DIR / "baseline"

DB_PATH = DATA_DIR / "kavach.db"
ACCESS_LOG = DATA_DIR / "access.log"          # written by the demo site, read by Kavach
EVAL_PATH = DATA_DIR / "lab_evaluation.json"
BASELINE_CSV = BASELINE_DIR / "lab_baseline.csv"
MODEL_PATH = MODEL_DIR / "kavach_iforest.joblib"
SCALER_PATH = MODEL_DIR / "kavach_scaler.joblib"

# ---- Windows: requests from one IP are summarised per time window ----------
WINDOW_SECONDS = 10
FLUSH_DELAY = 2          # wait this long after a window ends before analysing it

# Numeric features of one (IP, window). hour_of_day is stored for display only.
FEATURES = [
    "request_rate",
    "failed_logins",
    "session_duration",
    "unique_endpoints",
    "bytes_transferred",
    "login_attempts",
]

FEATURE_LABELS = {
    "request_rate": "Request rate (req/min)",
    "failed_logins": "Failed logins",
    "session_duration": "Active time in window (s)",
    "unique_endpoints": "Distinct pages requested",
    "bytes_transferred": "Bytes sent to client",
    "login_attempts": "Login attempts",
}

# ---- Isolation Forest -------------------------------------------------------
N_ESTIMATORS = 200
RANDOM_STATE = 42
CONTAMINATION = 0.02

# ---- Rules (per 10 second window) ------------------------------------------
RULES = {
    "brute_force_failed_logins": 5,    # R1: 401 responses in one window
    "dos_request_rate": 300,           # R2: requests per minute (50+ in a window)
    "scan_unique_endpoints": 10,       # R3: distinct paths in one window
}

# ---- Incidents --------------------------------------------------------------
CORRELATION_WINDOW_SECONDS = 600
SEVERITY_HIGH_MIN = 60
SEVERITY_MEDIUM_MIN = 35

# ---- Demo site (the lab target). It only ever listens on this computer. ----
TARGET_HOST = "127.0.0.1"
TARGET_PORT = 9000
ADMIN_TOKEN = "kavach-lab-token"       # lets Kavach tell the demo site which IPs to block
