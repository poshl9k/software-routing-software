import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "hostinger_domains.py"
spec = importlib.util.spec_from_file_location("hostinger_domains", SCRIPT)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

FAKE_TOKEN = "SECRET_TEST_TOKEN"
ZONE = [
    {"name": "@", "type": "A", "ttl": 300, "records": [{"content": "48.103.254.105"}]},
    {"name": "my", "type": "A", "ttl": 300, "records": [{"content": "48.103.254.105"}]},
    {"name": "admin", "type": "A", "ttl": 300, "records": [{"content": "48.103.254.105"}]},
    {"name": "entry", "type": "A", "ttl": 300, "records": [{"content": "153.52.77.182"}]},
    {"name": "exit", "type": "A", "ttl": 300, "records": [{"content": "212.193.0.141"}]},
    {"name": "@", "type": "MX", "ttl": 3600, "records": [{"content": "mx.example."}]},
]


class FakeHandler(BaseHTTPRequestHandler):
    calls: list[tuple[str, str, dict | None]] = []

    def log_message(self, *_args):
        pass

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length)) if length else None
        self.calls.append((self.command, self.path, body))
        assert self.headers.get("Authorization") == "Bearer " + FAKE_TOKEN
        if self.command == "GET" and self.path == "/api/dns/v1/zones/vell-serv.xyz":
            payload = ZONE
        elif self.command == "POST" and self.path.endswith("/validate"):
            payload = {"message": "Request accepted"}
        elif self.command == "PUT" and self.path == "/api/dns/v1/zones/vell-serv.xyz":
            payload = {"message": "Request accepted"}
        elif self.command == "DELETE" and self.path == "/api/dns/v1/zones/vell-serv.xyz":
            payload = {"message": "Request accepted"}
        elif self.command == "GET" and self.path == "/api/domains/v1/portfolio":
            payload = [{"domain_name": "vell-serv.xyz", "status": "active"}]
        else:
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"code":"not_found","message":"unexpected path"}')
            return
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle


class CliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        FakeHandler.calls = []
        self.env_patch = unittest.mock.patch.dict(
            os.environ,
            {
                "HOSTINGER_API_TOKEN": FAKE_TOKEN,
                "HOSTINGER_API_BASE": f"http://127.0.0.1:{self.server.server_port}",
            },
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()

    def run_cli(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = module.main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_no_token(self, *outputs):
        for output in outputs:
            self.assertNotIn(FAKE_TOKEN, output)

    def test_records_read_only(self):
        code, out, err = self.run_cli("records", "vell-serv.xyz")
        self.assertEqual(code, 0, err)
        self.assertIn("admin", out)
        self.assertIn("48.103.254.105", out)
        self.assertEqual(FakeHandler.calls, [("GET", "/api/dns/v1/zones/vell-serv.xyz", None)])
        self.assert_no_token(out, err)

    def test_domains(self):
        code, out, err = self.run_cli("domains")
        self.assertEqual(code, 0, err)
        self.assertIn("vell-serv.xyz", out)

    def test_diff_OK(self):
        code, out, err = self.run_cli("diff", "vell-serv.xyz")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.count("OK\t"), 5)
        self.assertNotIn("CHANGE", out)

    def test_apply_plan_requires_confirmation(self):
        code, out, err = self.run_cli("apply-plan", "vell-serv.xyz")
        self.assertEqual(code, 1)
        self.assertIn("--confirm", err)
        self.assertEqual(FakeHandler.calls, [])

    def test_apply_plan_validates_then_updates(self):
        code, out, err = self.run_cli("apply-plan", "vell-serv.xyz", "--confirm")
        self.assertEqual(code, 0, err)
        methods = [call[0] for call in FakeHandler.calls]
        self.assertEqual(methods, ["GET", "POST", "PUT"])
        self.assertTrue(FakeHandler.calls[1][1].endswith("/validate"))
        payload = FakeHandler.calls[2][2]
        self.assertIs(payload["overwrite"], True)
        self.assertEqual(
            [(r["name"], r["type"], r["records"][0]["content"]) for r in payload["zone"]],
            [(name, kind, content) for name, kind, content in module.PLAN_RECORDS],
        )
        self.assertIn("Zone backup:", out)
        self.assert_no_token(out, err)

    def test_apply_plan_rejects_other_domain(self):
        code, _out, err = self.run_cli("apply-plan", "example.org", "--confirm")
        self.assertEqual(code, 1)
        self.assertIn("defined for", err)
        self.assertEqual(FakeHandler.calls, [])

    def test_delete_requires_double_confirmation(self):
        code, _out, err = self.run_cli("delete-record", "vell-serv.xyz", "old", "A", "--confirm")
        self.assertEqual(code, 1)
        self.assertIn("--i-understand", err)
        self.assertEqual(FakeHandler.calls, [])

    def test_delete_sends_filter(self):
        code, out, err = self.run_cli(
            "delete-record", "vell-serv.xyz", "old", "A", "--confirm", "--i-understand"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(FakeHandler.calls[-1][2], {"filters": [{"name": "old", "type": "A"}]})
        self.assert_no_token(out, err)

    def test_invalid_record_type(self):
        code, _out, err = self.run_cli("set-record", "vell-serv.xyz", "@", "A", "nope", "--confirm")
        self.assertEqual(code, 1)
        self.assertIn("ipv4", err.lower())

    @unittest.skipIf(os.name == "nt", "POSIX mode bits are authoritative on Unix")
    def test_token_file_must_be_private(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as stream:
            stream.write(FAKE_TOKEN + "\n")
            path = stream.name
        try:
            os.chmod(path, 0o644)
            with unittest.mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("HOSTINGER_API_TOKEN", None)
                os.environ["HOSTINGER_API_TOKEN_FILE"] = path
                code, _out, err = self.run_cli("domains")
            self.assertEqual(code, 1)
            self.assertIn("owner-only", err)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
