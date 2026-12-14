"""Local-only HTTP honeypot with JSONL logging and repeated-/admin detection.

Educational decoy; no credentials are requested, stored, or authenticated.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit


HOME_PAGE = b"""<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">
<title>System Status</title><body><h1>System Status</h1>
<p>Local test service is running.</p><a href=\"/admin\">Administration</a>
</body></html>"""
ADMIN_PAGE = b"""<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">
<title>Administration</title><body><h1>Administrator Portal</h1>
<p>Demo page only. No login or real administrative functionality is available.</p>
</body></html>"""
NOT_FOUND = b"Not found.\n"
METHOD_NOT_ALLOWED = b"Method not allowed.\n"


def utc_now() -> str:
    """Create an ISO-8601 timestamp in UTC."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class EventStore:
    """Save independent JSON-lines request and alert events, thread safely."""

    def __init__(self, directory: Path):
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True)
        self.requests_path = directory / "requests.jsonl"
        self.alerts_path = directory / "alerts.jsonl"
        self.lock = threading.Lock()

    def append(self, path: Path, event: dict) -> None:
        record = json.dumps(event, ensure_ascii=True, sort_keys=True)
        with self.lock:
            with path.open("a", encoding="utf-8") as log_file:
                log_file.write(record + "\n")


class AdminBurstDetector:
    """Detect one alert per run of >= threshold admin hits per source IP.

    A source can trigger again after its previous window expires. The clock
    dependency permits deterministic tests without sleeping for a minute.
    """

    def __init__(self, threshold: int = 3, window_seconds: float = 60.0, clock=None):
        if threshold < 2 or window_seconds <= 0:
            raise ValueError("threshold must be >= 2 and window must be > 0")
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.clock = clock if clock is not None else time.monotonic
        self.hits = defaultdict(deque)
        self.alerted = set()
        self.lock = threading.Lock()

    def observe(self, source_ip: str, path: str) -> int | None:
        """Return hit count on a NEW alert, otherwise None."""
        if path.rstrip("/") != "/admin":
            return None
        with self.lock:
            now = self.clock()
            events = self.hits[source_ip]
            while events and now - events[0] >= self.window_seconds:
                events.popleft()
            if len(events) < self.threshold:
                self.alerted.discard(source_ip)
            events.append(now)
            if len(events) >= self.threshold and source_ip not in self.alerted:
                self.alerted.add(source_ip)
                return len(events)
        return None


class HoneypotServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, store: EventStore, detector: AdminBurstDetector):
        super().__init__(address, HoneypotHandler)
        self.store = store
        self.detector = detector


class HoneypotHandler(BaseHTTPRequestHandler):
    """Return harmless decoy pages and record requests without sensitive data."""

    server: HoneypotServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format_string: str, *args) -> None:
        # Prevent default logging of full request URLs (which may contain secrets).
        return

    def _handle(self, send_body: bool = True) -> None:
        # Ignore query strings by design: URLs may contain tokens or credentials.
        route = urlsplit(self.path).path
        method = self.command
        if method not in {"GET", "HEAD", "POST"}:
            body, status = METHOD_NOT_ALLOWED, 405
        elif route == "/":
            body, status = HOME_PAGE, 200
        elif route.rstrip("/") == "/admin":
            body, status = ADMIN_PAGE, 200
        else:
            body, status = NOT_FOUND, 404

        # For POST, consume and discard at most a small bounded request body.
        # No password fields or request body content are saved.
        if method == "POST":
            try:
                body_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                body_len = -1
            if body_len < 0 or body_len > 4096:
                body, status = b"Request body too large or invalid.\n", 413
                self.close_connection = True
            elif body_len:
                self.rfile.read(body_len)

        record = {
            "timestamp_utc": utc_now(),
            "client_ip": self.client_address[0],
            "method": method,
            "path": route[:512],
            "status": status,
        }
        self.server.store.append(self.server.store.requests_path, record)
        print(f"[REQUEST] {record['timestamp_utc']} {record['client_ip']} "
              f"{method} {record['path']} -> {status}", flush=True)
        # Count successful requests only, never POST bodies or login data.
        if status == 200:
            count = self.server.detector.observe(record["client_ip"], route)
            if count is not None:
                alert = {
                    "timestamp_utc": utc_now(),
                    "type": "repeated_admin_requests",
                    "client_ip": record["client_ip"],
                    "path": "/admin",
                    "count_in_window": count,
                    "threshold": self.server.detector.threshold,
                    "window_seconds": self.server.detector.window_seconds,
                }
                self.server.store.append(self.server.store.alerts_path, alert)
                print(f"[ALERT] {alert['client_ip']} accessed /admin "
                      f"{count} times within {alert['window_seconds']:g}s", flush=True)

        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if status == 200
                         else "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle(send_body=False)

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()


def local_address(value: str) -> str:
    """Reject binding to an externally accessible interface."""
    if value == "localhost":
        return "127.0.0.1"
    try:
        if ipaddress.ip_address(value).is_loopback and ":" not in value:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("Only localhost / 127.0.0.1 is allowed")


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only educational web honeypot")
    parser.add_argument("--host", type=local_address, default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--log-dir", type=Path, default=Path("logs"))
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")

    store = EventStore(args.log_dir)
    detector = AdminBurstDetector()
    try:
        server = HoneypotServer((args.host, args.port), store, detector)
    except OSError as exc:
        parser.error(f"Cannot start server on {args.host}:{args.port}: {exc}")
    print("CYB 333 | Python Web Honeypot", flush=True)
    print(f"Listening on http://{args.host}:{args.port}/", flush=True)
    print("Decoy admin page: /admin", flush=True)
    print(f"Request log: {store.requests_path.resolve()}", flush=True)
    print(f"Alert log: {store.alerts_path.resolve()}", flush=True)
    print("Detection: 3 /admin requests from one IP within 60 seconds", flush=True)
    print("Press Ctrl+C to stop. Localhost only; do not expose publicly.\n", flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        print("\nShutting down cleanly...", flush=True)
    finally:
        server.server_close()
        print("Server stopped.", flush=True)


if __name__ == "__main__":
    main()
