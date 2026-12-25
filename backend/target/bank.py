"""Acme Bank demo site: the lab target that Kavach protects.

A small real web server. Every request is written to data/access.log in Apache combined
format, exactly like a production site would, and Kavach reads that log. The site also
accepts block instructions from Kavach: a blocked IP gets 403 on every request.

It sits behind a "proxy", so it reads the client address from X-Forwarded-For. That lets the
lab act as several different clients from one laptop. It only listens on 127.0.0.1.

Run by Kavach from the Attack Lab page, or by hand:
    python -m uvicorn target.bank:app --port 9000
"""

import random
import threading
from datetime import datetime, timezone
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from app import config

app = FastAPI(title="Acme Bank (demo target)", docs_url=None, redoc_url=None, openapi_url=None)

USERS = {"student": "Kavach@2026", "asha": "Welcome#7", "ravi": "Bank!Safe9"}
BLOCKED = set()
LOG_LOCK = threading.Lock()
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "-"


def write_log(request: Request, ip: str, status: int, size: str) -> None:
    now = datetime.now(timezone.utc).astimezone()
    stamp = f"{now.day:02d}/{MONTHS[now.month - 1]}/{now.year}:{now:%H:%M:%S} {now:%z}"
    target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    agent = request.headers.get("user-agent", "-").replace('"', "'")
    line = f'{ip} - - [{stamp}] "{request.method} {target} HTTP/1.1" {status} {size} "-" "{agent}"\n'
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    with LOG_LOCK:
        with open(config.ACCESS_LOG, "a", encoding="utf-8") as f:
            f.write(line)


@app.middleware("http")
async def access_log(request: Request, call_next):
    if request.url.path.startswith("/_"):          # admin and health calls are not site traffic
        return await call_next(request)
    ip = client_ip(request)
    if ip in BLOCKED:
        response = JSONResponse({"detail": "Blocked by Kavach"}, status_code=403)
    else:
        response = await call_next(request)
    write_log(request, ip, response.status_code, response.headers.get("content-length", "0"))
    return response


def page(title: str, kb: float) -> HTMLResponse:
    rows = max(1, int(kb * random.uniform(0.8, 1.2) * 1024 // 42))
    body = (f"<html><head><title>{title} - Acme Bank</title></head><body><h1>{title}</h1>"
            + "<p>Account activity row placeholder.</p>" * rows + "</body></html>")
    return HTMLResponse(body)


@app.get("/")
def home():
    return page("Welcome", 6)


@app.get("/dashboard")
def dashboard():
    return page("Dashboard", 18)


@app.get("/accounts")
def accounts():
    return page("Accounts", 12)


@app.get("/cards")
def cards():
    return page("Cards", 9)


@app.get("/statements")
def statements():
    return page("Statements", 45)


@app.get("/profile")
def profile():
    return page("Profile", 5)


@app.get("/login")
def login_page():
    return page("Sign in", 3)


@app.get("/api/balance")
def balance():
    return {"account": "XXXX-4821", "balance": round(random.uniform(1000, 90000), 2), "currency": "INR"}


@app.post("/login")
async def login(request: Request):
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    user = (form.get("username") or [""])[0]
    password = (form.get("password") or [""])[0]
    if USERS.get(user) == password and password:
        return {"status": "ok", "user": user}
    return JSONResponse({"status": "error", "detail": "Invalid username or password"}, status_code=401)


# ---- Admin endpoints used by Kavach (localhost only, shared token) ---------

def _authorised(request: Request) -> bool:
    return request.headers.get("x-kavach-token") == config.ADMIN_TOKEN


@app.get("/_health")
def health():
    return {"status": "ok", "blocked": len(BLOCKED)}


@app.post("/_admin/block")
async def admin_block(request: Request):
    if not _authorised(request):
        return JSONResponse({"detail": "forbidden"}, status_code=403)
    data = await request.json()
    ip = str(data.get("ip", "")).strip()
    if not ip:
        return JSONResponse({"detail": "ip required"}, status_code=400)
    if data.get("blocked", True):
        BLOCKED.add(ip)
    else:
        BLOCKED.discard(ip)
    return {"ip": ip, "blocked": ip in BLOCKED, "total": len(BLOCKED)}


@app.post("/_admin/clear")
async def admin_clear(request: Request):
    if not _authorised(request):
        return JSONResponse({"detail": "forbidden"}, status_code=403)
    BLOCKED.clear()
    return {"total": 0}
