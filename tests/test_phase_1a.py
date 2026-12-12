"""Offline ASGI regression tests. No project storage or dotenv loading."""
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("OPENROUTER_API_KEY", "EXOAI_HMAC_SECRET", "EXOAI_OPERATOR_KEY",
         "EXOAI_HR_KEY", "EXOAI_AUDITOR_KEY")
CONFIG = {name: chr(65 + i) * 40 for i, name in enumerate(NAMES)}
CLIENT = httpx.AsyncClient


def load(name="api"):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Foundation(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory)
        self.enterContext(patch.dict(os.environ, CONFIG, clear=True))
        self.enterContext(patch.object(socket.socket, "connect",
                                      side_effect=AssertionError("Network disabled")))

    def test_required_gateway_settings(self):
        for key in NAMES:
            for value in (None, "", "   "):
                with self.subTest(key=key, empty=value is None), patch.dict(os.environ):
                    if value is None:
                        del os.environ[key]
                    else:
                        os.environ[key] = value
                    with self.assertRaisesRegex(RuntimeError, key):
                        load()
                    self.assertFalse(Path("exoai_audit.db").exists())

    def test_weak_or_reused_settings(self):
        for key in NAMES[1:]:
            with patch.dict(os.environ, {key: "short"}), self.assertRaises(RuntimeError):
                load()
            with patch.dict(os.environ, {key: CONFIG[NAMES[0]]}), self.assertRaises(RuntimeError):
                load()

    def test_bot_missing_token(self):
        with self.assertRaisesRegex(RuntimeError, "TG_TOKEN"):
            load("bot")

    def test_ignore_rules(self):
        paths = [".env", ".env.local", "credentials.json", "cert.key", ".venv/bin/python",
                 "__pycache__/x.pyc", "x.sqlite3", "x.db-wal", "x.db-shm", "x.db",
                 "security_audit.log.1", "x.bak", "TECHNICAL_AUDIT.md", "PHASE_1A_REPORT.md"]
        result = subprocess.run(["git", "check-ignore", "--no-index", *paths, ".env.example"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.splitlines(), paths)
        for line in (ROOT / ".env.example").read_text().splitlines():
            if line and not line.startswith("#"):
                self.assertTrue(line.endswith("="))

    async def request(self, handler, stream=False, auth=True, write_audit=False):
        app = load()
        def upstream(**kwargs):
            self.assertIs(kwargs.get("verify"), True)
            self.assertIs(kwargs.get("trust_env"), False)
            return CLIENT(transport=httpx.MockTransport(handler), **kwargs)

        with patch.object(httpx, "AsyncClient", upstream), patch.object(
                app, "record_audit_event", wraps=app.record_audit_event if write_audit else None) as audit:
            async with CLIENT(transport=httpx.ASGITransport(app=app.app),
                              base_url="http://test.invalid") as client:
                response = await client.post("/v1/chat/completions", json={
                    "messages": [{"role": "user", "content": "synthetic"}], "stream": stream
                }, headers={"Authorization": "Bearer " + CONFIG[NAMES[2]]} if auth else {})
        return response, audit

    async def test_reject_unauthorized(self):
        response, audit = await self.request(lambda _: self.fail("upstream called"), auth=False)
        self.assertEqual(response.status_code, 401)
        audit.assert_not_called()

    async def test_tls_and_success(self):
        def success(request):
            self.assertEqual(request.url.scheme, "https")
            self.assertEqual(request.url.host, "openrouter.ai")
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
        response, audit = await self.request(success)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["choices"][0]["message"]["content"], "ok")
        self.assertFalse(response.json()["exoai_meta"]["failover_triggered"])
        audit.assert_called_once()

    async def test_retry_success(self):
        replies = iter([httpx.Response(503), httpx.Response(200, json={
            "choices": [{"message": {"content": "recovered"}}]})])
        response, _ = await self.request(lambda _: next(replies))
        self.assertTrue(response.json()["exoai_meta"]["failover_triggered"])
        self.assertEqual(response.json()["choices"][0]["message"]["content"], "recovered")

    async def assert_failure(self, handler, expected, stream=False):
        response, audit = await self.request(handler, stream=stream)
        self.assertEqual(response.status_code, expected)
        self.assertEqual(set(response.json()), {"error", "request_id"})
        self.assertEqual(response.json()["error"], "UPSTREAM_FAILED")
        audit.assert_called_once()
        self.assertEqual(audit.call_args.kwargs["status"], "FAILED")
        self.assertEqual(audit.call_args.kwargs["request_id"], response.json()["request_id"])

    async def test_provider_errors(self):
        for status, expected in [(401, 502), (429, 503), (500, 502), (503, 503), (504, 504)]:
            with self.subTest(status=status):
                await self.assert_failure(lambda _: httpx.Response(status), expected)

    async def test_timeout_and_connection_failure(self):
        for error, expected in [(httpx.ReadTimeout, 504), (httpx.ConnectError, 502)]:
            def fail(_):
                raise error("synthetic")
            await self.assert_failure(fail, expected)

    async def test_invalid_content(self):
        for body in ["invalid", "{}", '{"choices":[]}', '{"choices":[{"message":{"content":" "}}]}',
                     '{"choices":[{"message":{"content":null}}]}']:
            await self.assert_failure(lambda _: httpx.Response(200, text=body), 502)

    async def test_no_simulated_stream_on_failure(self):
        await self.assert_failure(lambda _: httpx.Response(503), 503, stream=True)

    async def test_failure_writes_temporary_audit(self):
        response, audit = await self.request(lambda _: httpx.Response(503), write_audit=True)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(audit.call_args.kwargs["event_type"], "UPSTREAM_FAILED")
        self.assertTrue(Path("exoai_audit.db").is_file())
        self.assertGreater(Path("security_audit.log").stat().st_size, 0)
