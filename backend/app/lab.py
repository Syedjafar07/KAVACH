"""Attack Lab: starts the demo site and sends real HTTP traffic to it.

Everything here targets the demo site on this computer (127.0.0.1) and nothing else.
The target address is fixed in config.py and is not accepted from the web API.

Traffic kinds
  normal       ordinary users browsing, a few of whom mistype a password or click fast
  brute_force  guesses passwords against POST /login
  dos          floods the site with requests
  scan         probes many hidden paths (/admin, /.git, /backup ...)
Intensity: stealth (slow, stays under the fixed rules), normal, aggressive.
For "normal" traffic, intensity sets how many users are browsing.
"""

import http.client
import json
import random
import subprocess
import sys
import threading
import time
from collections import Counter

from . import config

KINDS = ["normal", "brute_force", "dos", "scan"]
INTENSITIES = ["stealth", "normal", "aggressive"]

ATTACKER_PREFIXES = ["203.0.113", "198.51.100", "192.0.2"]     # RFC 5737 documentation ranges
USER_IPS = [f"10.20.1.{n}" for n in range(11, 60)]
PAGES = ["/", "/dashboard", "/accounts", "/cards", "/statements", "/profile", "/api/balance"]
USERNAMES = ["admin", "root", "student", "manager", "test", "user"]
PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "abc123", "111111", "letmein", "welcome", "monkey",
    "dragon", "master", "login", "admin123", "iloveyou", "sunshine", "princess", "football", "shadow",
    "trustno1", "passw0rd", "123123", "000000", "1q2w3e4r", "zaq12wsx", "bank1234", "acme2024",
    "changeme", "root123", "test1234", "hello123", "qazwsx", "freedom", "whatever", "secret",
]
SCAN_PATHS = [
    "/admin", "/administrator", "/backup", "/backup.zip", "/.git/config", "/.env", "/config", "/config.php",
    "/db", "/database.sql", "/phpmyadmin", "/shell", "/wp-admin", "/wp-login.php", "/server-status",
    "/console", "/debug", "/test", "/old", "/tmp", "/uploads", "/private", "/internal", "/api/v1/users",
    "/api/admin", "/api/keys", "/logs", "/log/access.log", "/robots.txt", "/sitemap.xml", "/.htaccess",
    "/cgi-bin/", "/manager/html", "/login.php", "/register", "/reset", "/staff", "/hr", "/finance",
    "/payroll", "/export", "/download", "/files", "/static/..", "/.svn/entries", "/.DS_Store",
    "/package.json", "/composer.json", "/Dockerfile", "/id_rsa", "/swagger", "/actuator", "/metrics",
    "/healthz", "/status", "/info.php", "/phpinfo.php", "/cpanel", "/webmail",
]


# ---------------------------------------------------------------- the demo site

_target_proc = None
_target_log = None


def target_url() -> str:
    return f"http://{config.TARGET_HOST}:{config.TARGET_PORT}"


def _call(method: str, path: str, payload=None, admin: bool = False, timeout: float = 1.5):
    try:
        conn = http.client.HTTPConnection(config.TARGET_HOST, config.TARGET_PORT, timeout=timeout)
        headers = {"User-Agent": "kavach-control/1.0"}
        body = None
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        if admin:
            headers["X-Kavach-Token"] = config.ADMIN_TOKEN
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status
    except (OSError, http.client.HTTPException):
        return 0


def target_up() -> bool:
    return _call("GET", "/_health", timeout=0.6) == 200


def push_block(ip: str, blocked: bool) -> bool:
    """Tell the demo site to block or unblock an IP. False when the site is not running."""
    return _call("POST", "/_admin/block", {"ip": ip, "blocked": blocked}, admin=True) == 200


def start_target() -> dict:
    global _target_proc, _target_log
    if target_up():
        return {"up": True, "message": "Demo site is already running."}
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    _target_log = open(config.DATA_DIR / "target.log", "w")
    _target_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "target.bank:app", "--host", config.TARGET_HOST,
         "--port", str(config.TARGET_PORT), "--log-level", "warning"],
        cwd=str(config.BASE_DIR), stdout=_target_log, stderr=_target_log,
    )
    for _ in range(40):
        if target_up():
            return {"up": True, "message": "Demo site started."}
        if _target_proc.poll() is not None:
            break
        time.sleep(0.25)
    return {"up": False, "message": f"Demo site did not start. Is port {config.TARGET_PORT} free? See data/target.log."}


def stop_target() -> None:
    global _target_proc
    if _target_proc is not None and _target_proc.poll() is None:
        _target_proc.terminate()
        try:
            _target_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _target_proc.kill()
    _target_proc = None


def clear_target_blocks() -> None:
    _call("POST", "/_admin/clear", {}, admin=True)


# ---------------------------------------------------------------- traffic runs

class Client:
    """One simulated client: a source IP, a user agent that carries the lab label, a connection."""

    def __init__(self, ip: str, label: str):
        self.ip = ip
        self.agent = f"kavach-lab/1.0 ({label})"
        self.conn = None

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except OSError:
                pass
            self.conn = None

    def request(self, method: str, path: str, body: str = None) -> int:
        headers = {"X-Forwarded-For": self.ip, "User-Agent": self.agent}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        for _ in range(2):
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPConnection(config.TARGET_HOST, config.TARGET_PORT, timeout=3)
                self.conn.request(method, path, body=body, headers=headers)
                resp = self.conn.getresponse()
                resp.read()
                return resp.status
            except (OSError, http.client.HTTPException):
                self.close()
        return 0


class Run:
    def __init__(self, kind: str, intensity: str, duration: int, label: str):
        self.id = f"{kind}-{int(time.time() * 1000) % 10_000_000}"
        self.kind, self.intensity, self.duration, self.label = kind, intensity, duration, label
        self.ip = None if kind == "normal" else f"{random.choice(ATTACKER_PREFIXES)}.{random.randint(2, 253)}"
        self.started = time.time()
        self.end = self.started + duration
        self.ended = None
        self.stop = threading.Event()
        self.threads = []
        self.counts = Counter()
        self.sent = 0
        self.users = 0
        self.lock = threading.Lock()

    def hit(self, status: int) -> None:
        with self.lock:
            self.sent += 1
            self.counts[status] += 1

    @property
    def active(self) -> bool:
        return any(t.is_alive() for t in self.threads)

    def running(self) -> bool:
        return not self.stop.is_set() and time.time() < self.end

    def pause(self, seconds: float) -> None:
        self.stop.wait(max(0.0, seconds))

    def to_dict(self) -> dict:
        active = self.active
        if not active and self.ended is None:
            self.ended = time.time()
        elapsed = (self.ended or time.time()) - self.started
        with self.lock:
            counts = {str(k): v for k, v in self.counts.items()}
            sent = self.sent
        return {
            "id": self.id, "kind": self.kind, "intensity": self.intensity, "ip": self.ip,
            "users": self.users, "duration": self.duration, "elapsed": round(min(elapsed, self.duration), 1),
            "active": active, "sent": sent, "counts": counts, "label": self.label,
            "started": self.started,
        }


RUNS = []
JOB = {"kind": None, "running": False, "progress": 0.0, "message": "", "error": None}


def _brute_force(run: Run):
    delay = {"stealth": 3.0, "normal": 0.25, "aggressive": 0.1}[run.intensity]
    client = Client(run.ip, run.label)
    i = 0
    while run.running():
        user = random.choice(USERNAMES)
        run.hit(client.request("POST", "/login", f"username={user}&password={PASSWORDS[i % len(PASSWORDS)]}"))
        i += 1
        run.pause(delay * random.uniform(0.8, 1.2))
    client.close()


def _dos(run: Run, worker: int):
    delay = {"stealth": 0.25, "normal": 0.03, "aggressive": 0.02}[run.intensity]
    client = Client(run.ip, run.label)
    while run.running():
        run.hit(client.request("GET", random.choice(PAGES)))
        run.pause(delay * random.uniform(0.7, 1.3))
    client.close()


def _scan(run: Run):
    delay = {"stealth": 1.3, "normal": 0.35, "aggressive": 0.12}[run.intensity]
    client = Client(run.ip, run.label)
    paths = SCAN_PATHS[:]
    random.shuffle(paths)
    i = 0
    while run.running():
        run.hit(client.request("GET", paths[i % len(paths)]))
        i += 1
        run.pause(delay * random.uniform(0.8, 1.2))
    client.close()


def _user(run: Run, ip: str, persona: str):
    client = Client(ip, run.label)
    time.sleep(random.uniform(0, 3))
    while run.running():
        if persona == "regular":
            run.hit(client.request("GET", random.choice(PAGES)))
            if random.random() < 0.06:
                run.hit(client.request("POST", "/login", "username=student&password=Kavach@2026"))
            run.pause(random.uniform(2.5, 7))
        elif persona == "forgetful":
            for _ in range(random.randint(2, 3)):
                run.hit(client.request("POST", "/login", "username=asha&password=wrong" + str(random.randint(1, 99))))
                run.pause(random.uniform(1, 2))
            run.hit(client.request("POST", "/login", "username=asha&password=Welcome#7"))
            run.hit(client.request("GET", "/dashboard"))
            run.pause(random.uniform(10, 20))
        else:  # power user: bursts of quick clicks, then a pause
            for _ in range(random.randint(5, 9)):
                run.hit(client.request("GET", random.choice(PAGES)))
                run.pause(random.uniform(0.3, 0.8))
            run.pause(random.uniform(8, 15))
    client.close()


def start_run(kind: str, intensity: str, duration: int, label: str = None) -> Run:
    if kind not in KINDS or intensity not in INTENSITIES:
        raise ValueError("Unknown traffic kind or intensity")
    duration = max(5, min(int(duration), 300))
    label = label or ("normal" if kind == "normal" else kind)
    run = Run(kind, intensity, duration, label)
    if kind == "normal":
        users = {"stealth": 4, "normal": 8, "aggressive": 14}[intensity]
        run.users = users
        for ip in random.sample(USER_IPS, users):
            persona = random.choices(["regular", "forgetful", "power"], [70, 15, 15])[0]
            run.threads.append(threading.Thread(target=_user, args=(run, ip, persona), daemon=True))
    elif kind == "brute_force":
        run.threads.append(threading.Thread(target=_brute_force, args=(run,), daemon=True))
    elif kind == "dos":
        workers = {"stealth": 1, "normal": 3, "aggressive": 6}[intensity]
        run.threads += [threading.Thread(target=_dos, args=(run, n), daemon=True) for n in range(workers)]
    else:
        run.threads.append(threading.Thread(target=_scan, args=(run,), daemon=True))
    RUNS.append(run)
    del RUNS[:-12]
    for t in run.threads:
        t.start()
    return run


def stop_all() -> None:
    for run in RUNS:
        run.stop.set()


def status() -> dict:
    return {
        "target": {"up": target_up(), "port": config.TARGET_PORT, "url": target_url()},
        "runs": [r.to_dict() for r in reversed(RUNS)],
        "job": dict(JOB),
    }


def set_job(**kw) -> None:
    JOB.update(kw)


def wait_for(run: Run, progress=None) -> None:
    while run.active:
        if progress:
            progress(min(1.0, (time.time() - run.started) / run.duration))
        time.sleep(0.5)


# ---------------------------------------------------------------- baseline recording

def record_baseline(seconds: int = 90) -> None:
    """Record normal browsing as the Isolation Forest's baseline, then retrain it."""
    from . import ml
    from .collector import collector
    set_job(kind="baseline", running=True, progress=0.0, error=None, message="Starting normal traffic...")
    try:
        if not start_target()["up"]:
            raise RuntimeError("The demo site is not running.")
        collector.begin_capture()
        run = start_run("normal", "normal", seconds, label="baseline")
        wait_for(run, lambda p: set_job(progress=round(p * 0.9, 3), message="Recording normal browsing..."))
        set_job(progress=0.92, message="Closing the last windows...")
        time.sleep(config.WINDOW_SECONDS + config.FLUSH_DELAY + 2)
        windows = collector.end_capture()
        if len(windows) < 30:
            raise RuntimeError(f"Only {len(windows)} windows were recorded. Try a longer recording.")
        det = ml.retrain_from_windows(windows)
        set_job(running=False, progress=1.0, message=f"Baseline ready: model trained on {det.training_windows} real windows.")
    except Exception as exc:
        collector.end_capture()
        set_job(running=False, error=str(exc), message="Baseline recording failed.")
