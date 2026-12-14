"""Send safe local requests to an already-running honeypot and show outcomes."""
import argparse
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser(description="Test a local honeypot")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    root = f"http://127.0.0.1:{args.port}"
    print("CYB 333 demo: normal, unknown, and repeated /admin requests")
    for route in ("/", "/not-a-real-page", "/admin", "/admin", "/admin"):
        try:
            with urllib.request.urlopen(root + route, timeout=3) as response:
                print(f"GET {route:<20} -> HTTP {response.status}")
        except urllib.error.HTTPError as exc:
            print(f"GET {route:<20} -> HTTP {exc.code}")
        except urllib.error.URLError as exc:
            print(f"Cannot connect to local server: {exc.reason}")
            raise SystemExit(1)
    print("Done. Inspect logs/requests.jsonl and logs/alerts.jsonl.")


if __name__ == "__main__":
    main()
