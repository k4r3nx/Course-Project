# Python Web Honeypot with Automated Log Analysis

**CYB 333 – Security Automation | Karen Aguilar | Final Project**

## Overview

A small Python HTTP honeypot that runs **only on localhost** and serves a harmless fake administrator page. It records HTTP request metadata as JSON Lines and automatically detects repeated visits to `/admin` from the same source IP address. This is an educational demonstration of event collection, rule-based alerting, logging, safe testing, and basic network programming—not an Internet-facing security product.

The project was selected because I wanted hands-on experience with what a decoy service records and how an analyst could use that information to notice patterns.

## Implemented features

| Feature | Behavior |
| --- | --- |
| Local-only web server | Defaults to `127.0.0.1:8080`; rejects non-loopback host settings |
| Main page | `GET /` responds HTTP 200 with a basic status page |
| Decoy administrator page | `GET /admin` responds HTTP 200; **no working login form or authentication** |
| Missing page | Unknown paths return HTTP 404 instead of crashing |
| Request log | Appends UTC timestamp, local client IP, HTTP method, URL path (without query strings), and status to `logs/requests.jsonl` |
| Alert rule | Three successful `/admin` requests from the same source IP in 60 seconds generate one alert in `logs/alerts.jsonl` |
| Alert reset | A new alert can be raised after the previous 60-second window expires and a new three-hit sequence occurs |
| Safer handling | Discards request bodies, omits query strings from logs, restricts POST size, and rejects unsupported methods |
| Testing | 12 automated unit/integration tests, plus a separate local demonstration script |

## Requirements

- **Python 3.10 or newer** (tested here with Python 3 in a controlled local environment; uses only standard-library modules).
- Windows, Linux or macOS with a terminal.
- VS Code optional; **Anaconda, Flask and other installations are not required**.
- A local TCP port (8080 by default) not already occupied.

`requirements.txt` confirms there are no third-party Python dependencies.

## Quick start on Windows

1. Download or clone the repository. Open the `Final-Project` folder containing `honeypot.py`.
2. Open **Terminal > New Terminal** in VS Code. Start the server:

   ```powershell
   py honeypot.py
   ```

3. Keep that terminal open. In a browser, open:

   - <http://127.0.0.1:8080/>
   - <http://127.0.0.1:8080/admin>

4. Open **another terminal** and run the automated demonstration:

   ```powershell
   py demo_test.py
   ```

5. The first terminal prints the HTTP events and one alert after the third admin request. The program also writes to `logs/requests.jsonl` and `logs/alerts.jsonl`. In PowerShell, view the logs with:

   ```powershell
   Get-Content logs/requests.jsonl
   Get-Content logs/alerts.jsonl
   ```

6. Stop the server with **Ctrl+C** in its terminal. Shutdown is handled cleanly.

**Other platforms:** use `python3` instead of `py` in the commands above.

### Optional settings

```powershell
py honeypot.py --port 9090 --log-dir logs
py demo_test.py --port 9090
```

`--host` accepts only `localhost` or `127.0.0.1`. The port must be between 1024 and 65535. To avoid mismatched ports, pass the same port to `demo_test.py`.

## Run automated tests

From the project directory:

```powershell
py -m unittest discover -s tests -v
```

The suite checks normal requests, invalid routes, 404 errors, correct three-hit alert behavior, repeated-hit suppression, 60-second reset, independent IP tracking, HEAD, rejected PUT, too-large POST, no query/body secrets in logs, and localhost-only binding. The verified execution in this project package passed **12 tests**.

## Expected outputs

Example local demonstration:

```text
GET /                    -> HTTP 200
GET /not-a-real-page     -> HTTP 404
GET /admin               -> HTTP 200
GET /admin               -> HTTP 200
GET /admin               -> HTTP 200
```

Example alert output:

```text
[ALERT] 127.0.0.1 accessed /admin 3 times within 60s
```

Logs use JSONL (one JSON object per line), so they can be inspected directly or analyzed with Python/Jupyter later. UTC timestamps allow consistent correlation with other event sources. Actual recorded test results are included under `evidence/`.

## Project layout

```text
Final-Project/
├── honeypot.py                 # HTTP server, JSONL logging, alert detector, CLI
├── demo_test.py                # Safe local request demonstration
├── tests/
│   └── test_honeypot.py       # Automated unit and integration tests
├── evidence/
│   ├── demo_output.txt        # Actual demonstration script output
│   ├── server_output.txt      # Actual server console output
│   ├── test_results.txt       # Actual 12-test suite results
│   └── demo_logs/             # Local example JSONL records
├── requirements.txt           # No third-party dependencies
├── .gitignore                 # Ignores local runtime logs and caches
└── README.md
```

## Design and security notes

- Designed for **authorized localhost tests only**. Do not forward the port or expose it to an external interface.
- The decoy contains **no login form**, password collection, database, or real administrative capability. POST request contents are discarded, not logged.
- The request logger deliberately omits query strings because URLs may accidentally contain credentials or tokens. Application event logs are still sensitive and should be stored and shared carefully.
- The simple threshold is a demonstration, **not proof of an attack**. A user visiting `/admin` three times can cause an alert; alerts require analyst interpretation and could be false positives.
- Detection state lives in memory: it resets when the program restarts. The log files persist and are append-only for this demonstration.
- Traffic originating from a single localhost IP is treated as one source, which is appropriate for this small lab but does not represent multi-user real-world traffic.
- In a production implementation, add authentication for management, safe centralized logging, retention policies, stronger HTTP parsing, a separate analysis pipeline, and comprehensive threat modeling.

## AI assistance and review

ChatGPT assisted with project planning, implementation, automated test creation, debugging, README drafting, and report structure. The code and reported behavior were checked with a local test run: **12 tests passed** and a local demonstration produced one alert following three `/admin` requests. The final report must disclose the actual AI involvement and include screenshots of relevant prompts, as required by the course.

## Possible future improvements

- Read existing JSONL logs with a separate script or Jupyter notebook and graph request counts over time.
- Add additional detection rules for repeated 404 responses or unusual HTTP methods.
- Export alerts in a SIEM-compatible format and compare detections against known test cases.
- Add tests for concurrency, log rotation, resource limits, and time-window boundary conditions.
