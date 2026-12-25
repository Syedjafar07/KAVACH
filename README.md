# Kavach: Attack Detection and Response

Kavach watches the traffic going to a web server, spots attacks (brute force logins, request floods,
directory scans), opens an incident for each attacker, and lets you respond step by step. Blocking
really works: the demo site starts answering 403 to the blocked source.

Everything is free and runs on your own computer. No paid API, no Kali Linux.

## How the data is real

```
Attack Lab scripts / your browser -> Acme Bank demo site (port 9000) -> Apache-style access.log
   -> Kavach collector reads new log lines every second -> groups them per source IP into 10 s windows
   -> 6 numeric features -> rules + Isolation Forest -> incident -> analyst response -> block on demo site
```

* The demo site is a real FastAPI website. Every request is a real HTTP request written to a log file.
* The ML model is trained on a baseline you record from real normal browsing, not on generated numbers.
* You can also upload any Apache or Nginx access log (for example the NASA HTTP log).
* Lab traffic has a label in its user agent, used only for scoring. Detectors never read it.

## Run it

Backend (terminal 1, in `backend`):
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --port 8000
```
Frontend (terminal 2, in `frontend`):
```
npm install
npm run dev
```
Open http://localhost:5173. Port 9000 must be free for the demo site.

## Demo in 5 minutes

1. Attack Lab: Start demo site. Baseline already has 113 real windows.
2. Launch brute force (aggressive). Open Monitor and watch the live feed and chart.
3. A toast appears. Open Incidents: read why it was flagged, then Investigate, Contain, Eradicate, Recover, Close.
4. Firewall: see the blocked source. Download the incident report.
5. Attack Lab: Run evaluation (about 4 minutes). Quote only numbers from your own run.
6. Log Analysis: upload a real access log.

## Tests
```
cd backend
python -m pytest -q
```
