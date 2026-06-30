# Log File Analyzer for Intrusion Detection (SOC Dashboard + IDS)

A small SIEM-style dashboard and intrusion detection engine that runs locally. It reads Apache access logs and Linux SSH auth logs, parses them with regex, and runs a set of detection rules over the data using Pandas to flag things like brute-force logins, scanning, and request floods. Results show up on a dashboard, and you can also export them as a report.


---

## How it works

```
Log file (uploaded or simulated)
        |
        v
Flask backend
        |
        |-- parser.py     -> regex parsing (Apache CLF, SSH auth lines)
        |-- detector.py   -> detection rules (Pandas rolling windows)
        |-- threat_intel.py -> blacklist check + IP geolocation lookup
        |
        v
Pandas DataFrame (parsed + flagged events)
        |
        |-- Dashboard (Chart.js)
        |-- JSON / CSV / HTML report export
```

---

## Stack

- Python 3 — backend logic
- Pandas — grouping events and rolling time-window calculations
- Flask — REST API + serving the frontend
- Requests — IP geolocation/reputation lookups
- Chart.js (CDN) — dashboard charts
- HTML/CSS/JS — frontend, no framework

---

## Running it

Needs Python installed. Check with:
```bash
py --version
```

From the project root:
```bash
py run.py
```
This installs missing requirements (from `requirements.txt`), starts the server on `http://127.0.0.1:5000`, and opens the browser. If it doesn't open on its own, go to [http://localhost:5000](http://localhost:5000) manually.

Everything runs offline on localhost — no logs leave your machine.

---

## Detection rules

1. **DoS / request flood** — more than 60 requests from one IP in a 10-second window.
2. **SSH brute force** — 5+ failed logins from one IP within 5 minutes.
3. **Web login brute force** — repeated POST requests to `/login`, `/wp-login.php`, `/admin`, etc. in a short window.
4. **Directory/vulnerability scanning** — 15+ `403`/`404` responses from one IP within 2 minutes.
5. **Signature matching** on request paths for:
   - SQL injection (union/select patterns, etc.)
   - Path traversal (`../`, `..\`, `/etc/passwd`)
   - XSS (`<script>`, `javascript:`, `onerror`)
   - Sensitive file probing (`.env`, `.git/`, `wp-config.php`)

Thresholds for all of the above can be changed from the Settings page without touching code.

---

## Pages

- **Dashboard (`index.html`)** — metric cards, requests-vs-alerts timeline, severity breakdown, threat category chart, top offending IPs.
- **Upload (`upload.html`)** — drag-and-drop log upload, plus a simulator to generate fake Apache/SSH traffic (with attacks mixed in) for testing without real logs.
- **Logs (`logs.html`)** — paginated table of parsed log lines/alerts with search, filters, and a detail view for each entry. Export to JSON, CSV, or a print-ready HTML report.
- **Threats (`threats.html`)** — IP reputation lookup (geolocation, ISP, risk score) plus a static list of known bad IPs.
- **Settings (`settings.html`)** — change detection thresholds, updates live.

---

## Folder structure

```
.
├── backend/
│   ├── app.py            # Flask routes / API
│   ├── parser.py         # regex log parsing
│   ├── detector.py       # detection rules (Pandas)
│   ├── threat_intel.py   # IP reputation + geolocation
│   ├── report.py         # report/export generation
│   └── utils.py          # log simulator
├── frontend/
│   ├── css/styles.css
│   ├── js/
│   │   ├── dashboard.js
│   │   ├── upload.js
│   │   ├── logs.js
│   │   ├── threats.js
│   │   └── settings.js
│   ├── index.html
│   ├── upload.html
│   ├── logs.html
│   ├── threats.html
│   └── settings.html
├── requirements.txt
├── test_engine.py
├── run.py
└── README.md
```

---

## Notes / what's not done

- Threat intel is a static list + one geolocation API call, not a real live feed.
- Alerts aren't persisted to a database — they're regenerated each time you run an analysis.
- Only Apache and SSH log formats are supported right now; Nginx/Windows Event Logs would be the next thing to add.

