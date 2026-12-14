"""Unit and local HTTP integration tests; no external hosts are contacted."""
from pathlib import Path
import http.client
import json
import tempfile
import threading
import unittest

from honeypot import AdminBurstDetector, EventStore, HoneypotServer, local_address


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.now = [100.0]
        self.detector = AdminBurstDetector(clock=lambda: self.now[0])

    def test_three_admin_hits_trigger_once(self):
        self.assertIsNone(self.detector.observe("127.0.0.1", "/admin"))
        self.assertIsNone(self.detector.observe("127.0.0.1", "/admin"))
        self.assertEqual(self.detector.observe("127.0.0.1", "/admin"), 3)
        self.assertIsNone(self.detector.observe("127.0.0.1", "/admin"))

    def test_normal_requests_do_not_trigger(self):
        for _ in range(5):
            self.assertIsNone(self.detector.observe("127.0.0.1", "/"))
        self.assertIsNone(self.detector.observe("127.0.0.1", "/admin"))

    def test_window_expires_then_rearms(self):
        for _ in range(3):
            self.detector.observe("127.0.0.1", "/admin")
        self.now[0] += 61
        self.assertIsNone(self.detector.observe("127.0.0.1", "/admin"))
        self.assertIsNone(self.detector.observe("127.0.0.1", "/admin"))
        self.assertEqual(self.detector.observe("127.0.0.1", "/admin"), 3)

    def test_independent_ips(self):
        for _ in range(2):
            self.detector.observe("127.0.0.1", "/admin")
        self.assertIsNone(self.detector.observe("127.0.0.2", "/admin"))
        self.assertEqual(self.detector.observe("127.0.0.1", "/admin"), 3)
        self.assertIsNone(self.detector.observe("127.0.0.2", "/admin"))
        self.assertEqual(self.detector.observe("127.0.0.2", "/admin"), 3)

    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            AdminBurstDetector(threshold=1)
        with self.assertRaises(ValueError):
            AdminBurstDetector(window_seconds=0)


class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.store = EventStore(Path(cls.temp.name))
        cls.server = HoneypotServer(("127.0.0.1", 0), cls.store, AdminBurstDetector())
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
        cls.temp.cleanup()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        result = (response.status, response.read())
        conn.close()
        return result

    def test_pages_and_404(self):
        code, body = self.request("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn(b"System Status", body)
        code, body = self.request("GET", "/no-such-page")
        self.assertEqual(code, 404)
        self.assertIn(b"Not found", body)

    def test_three_admin_hits_write_one_alert(self):
        # Reset detection state to keep this test independent of other tests.
        self.server.detector = AdminBurstDetector()
        before = self.read_lines(self.store.alerts_path)
        for index in range(3):
            code, body = self.request("GET", "/admin")
            self.assertEqual(code, 200)
            self.assertIn(b"Administrator Portal", body)
            current = self.read_lines(self.store.alerts_path)
            self.assertEqual(len(current), len(before) + (1 if index == 2 else 0))
        after = self.read_lines(self.store.alerts_path)
        self.assertEqual(after[-1]["type"], "repeated_admin_requests")

    def test_query_string_and_post_body_not_logged(self):
        self.request("GET", "/?token=FAKE_SECRET_ONLY_FOR_TEST")
        self.request("POST", "/admin", body="password=FAKE_TEST_PASSWORD")
        content = self.store.requests_path.read_text(encoding="utf-8")
        self.assertNotIn("FAKE_SECRET_ONLY_FOR_TEST", content)
        self.assertNotIn("FAKE_TEST_PASSWORD", content)

    def test_head_has_no_body(self):
        code, body = self.request("HEAD", "/admin")
        self.assertEqual(code, 200)
        self.assertEqual(body, b"")

    def test_oversized_body_rejected(self):
        code, body = self.request("POST", "/", body="x" * 4097)
        self.assertEqual(code, 413)

    def test_other_methods_rejected(self):
        code, body = self.request("PUT", "/")
        self.assertEqual(code, 405)

    @staticmethod
    def read_lines(path):
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class BindingTests(unittest.TestCase):
    def test_local_bind_only(self):
        self.assertEqual(local_address("localhost"), "127.0.0.1")
        self.assertEqual(local_address("127.0.0.1"), "127.0.0.1")
        for address in ("0.0.0.0", "192.168.1.1", "example.com", "::1"):
            with self.assertRaises(Exception):
                local_address(address)


if __name__ == "__main__":
    unittest.main()
