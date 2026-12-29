import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch
import connector as c


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        files = patch.multiple(c, ROOT=root, FILE=root / "session.json")
        files.start()
        self.addCleanup(files.stop)

    def test_registration(self):
        self.assertEqual(c.callback("code=c&state=s&client_id=id", "s", None), ("id", "c"))
        self.assertEqual(c.callback("code=c&state=s", "s", "id"), ("id", "c"))

    def test_invalid_callbacks(self):
        for query in ("state=x&code=c", "state=s&error=access_denied", "state=s&code=c&code=d",
                      "state=s&client_id=x&code=c"):
            with self.assertRaises(c.Stop):
                c.callback(query, "s", "id")
        with self.assertRaises(c.Stop):
            c.callback("code=c&state=s", "s", None)

    def test_loopback(self):
        def browser(url):
            args = c.parse_qs(c.urlsplit(url).query)
            uri = args["redirect_uri"][0]
            self.assertTrue(uri.startswith("http://127.0.0.1:"))
            self.assertEqual(args["code_challenge_method"], ["S256"])
            self.assertEqual(args["client_id"], [c.DYNAMIC])
            import threading
            def return_code():
                with c.request(uri + "?state=" + args["state"][0] + "&client_id=id&code=c"):
                    pass
            t = threading.Thread(target=return_code)
            t.start()
            self.addCleanup(t.join, 3)
            return True

        tokens = dict(scope=c.PLAN, access_token="test", id_token="id", expires_in=600)
        with patch.object(c.webbrowser, "open", browser), patch.object(c, "exchange", return_value=tokens), \
                patch.object(c, "verified_subject", return_value="user"):
            c.login({"host": "local"})
        self.assertEqual(c.FILE.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(c.FILE.read_text())["client_id"], "id")

    def test_refresh(self):
        record = dict(scope=c.PLAN, expires=0, client_id="id", refresh_token="old")
        with patch.object(c, "exchange", return_value=dict(access_token="a", refresh_token="new", expires_in=60)):
            self.assertEqual(c.access(record), "a")
        self.assertEqual(json.loads(c.FILE.read_text())["refresh_token"], "new")

    def test_denied(self):
        with patch.object(c, "request") as network, redirect_stderr(io.StringIO()):
            with self.assertRaises(c.Stop):
                c.main(["models"])
            network.assert_not_called()

    def test_ask(self):
        c.save(dict(scope=c.PLAN, access_token="a", expires=c.time.time()+600))
        events = (b'data: {"type":"response.output_text.delta","delta":"Hi"}\n'
                  b'data: {"type":"response.completed","response":{"usage":{"input_tokens":3,"output_tokens":1}}}\n')
        out, err = io.StringIO(), io.StringIO()
        with patch.object(c, "request", return_value=io.BytesIO(events)) as network, \
                patch("builtins.input", return_value="private"), redirect_stdout(out), redirect_stderr(err):
            c.main(["ask", "example"])
        self.assertEqual(out.getvalue(), "Hi\n")
        self.assertIn("input 3", err.getvalue())
        self.assertNotIn("private", c.FILE.read_text())
        network.assert_called_once_with(c.API + "/responses", dict(model="example", store=False,
                                        stream=True, input=[dict(role="user", content="private")]), "a")

    def test_incomplete(self):
        for event in (b'data: [DONE]', b'data: {"type":"response.failed"}'):
            with self.assertRaises(c.Stop):
                c.stream([event])

    def test_logout(self):
        c.logout(dict(host="h", client_id="id", sub="s", access_token="a"))
        self.assertEqual(json.loads(c.FILE.read_text()), dict(host="h", client_id="id", sub="s"))

    def test_explicit_sync_only(self):
        target = dict(workspace=str(c.uuid.uuid4()), key_id=str(c.uuid.uuid4()), project=None)
        key = "cy-connect-" + "x" * 43
        c.save(dict(scope=c.PLAN, access_token="oauth", expires=c.time.time()+600))
        sent = []

        def fake(url, data, token):
            if url == c.API + "/responses":
                self.assertEqual(token, "oauth")
                return io.BytesIO(b'data: {"type":"response.completed","response":{"usage":{"input_tokens":8,"output_tokens":2}}}\n')
            self.assertEqual(url, c.REPORTS)
            self.assertEqual(token, key)
            sent.append(data)
            if data["action"] == "check":
                return io.BytesIO(json.dumps(dict(scopes=["connect-byos"], **target)).encode())
            return io.BytesIO(json.dumps(data).encode())

        with patch.object(c, "request", fake), patch.object(c.sys.stdin, "isatty", return_value=True), \
                patch.object(c.getpass, "getpass", return_value=key), patch("builtins.input", side_effect=["pair", "private", "private"]), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            c.main(["pair"])
            c.main(["ask", "gpt-secret"])
            self.assertEqual(len(sent), 1)
            c.main(["ask", "gpt-secret", "--sync"])
            self.assertEqual(len(sent), 3)
            self.assertEqual(sent[-1], dict(action="subscription", family="gpt", request_id=sent[-1]["request_id"],
                                           input_tokens=8, output_tokens=2))
            target["workspace"] = str(c.uuid.uuid4())
            with self.assertRaises(c.Stop):
                c.main(["ask", "gpt-test", "--sync"])
            c.main(["unpair"])
            self.assertNotIn(key, c.FILE.read_text())
            with self.assertRaises(c.Stop):
                c.main(["ask", "gpt-test", "--sync"])

    def test_no_retry_or_missing_usage(self):
        with patch.object(c, "read", side_effect=TimeoutError) as send, redirect_stderr(io.StringIO()) as err:
            c.report("key", "model", {})
            c.report("key", "model", {"input_tokens": True, "output_tokens": 2})
            send.assert_not_called()
            c.report("key", "model", {"input_tokens": 1, "output_tokens": 2})
            send.assert_called_once()
            self.assertIn("unconfirmed", err.getvalue())
