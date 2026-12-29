"""Offline tests for the optional localhost Drive flow."""
import http.client
import json
import io
import time
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import serve_pwa as app


class DriveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.App)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        app.SESSIONS.clear()
        self.config = patch.object(app, "credentials", return_value={"client_id": "test", "client_secret": "test"})
        self.config.start()
        self.addCleanup(self.config.stop)
        self.cookie = None

    def request(self, method, path, body=b"", **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        h = {"Host": "localhost:8787"}
        if self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers)
        conn.request(method, path, body=body, headers=h)
        response = conn.getresponse()
        data = response.read()
        if response.getheader("Set-Cookie"):
            self.cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        conn.close()
        return response.status, data, response.getheader("Location")

    def post(self, path, body=b""):
        return self.request("POST", path, body, Origin=app.ORIGIN, **{"X-Cryptofile": "1"})

    def test_preview_assets(self):
        for path in ("/preview/", "/preview/index.html", "/preview/style.css",
                     "/preview/locker.mjs", "/preview/diagnostics.mjs", "/preview/crypto.mjs",
                     "/preview/manifest.webmanifest", "/preview/icon-192.png",
                     "/preview/icon-512.png", "/preview/sw.js", "/passkeys.mjs"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0], 200)

    def test_reject_non_runtime_assets(self):
        for path in ("/preview/diagnostics.test.mjs", "/preview/browser.test.cjs",
                     "/preview/README.md", "/preview/../passkeys.mjs"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0], 404)

    def test_oauth_upload_disconnect(self):
        status, data, _ = self.request("GET", "/drive/status")
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(data)["connected"])
        status, data, _ = self.post("/drive/start")
        query = parse_qs(urlsplit(json.loads(data)["url"]).query)
        self.assertEqual(query["scope"], [app.SCOPE])
        self.assertEqual(query["redirect_uri"], [app.REDIRECT])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(self.request("GET", "/oauth/callback?state=wrong&code=x")[0], 400)
        with patch.object(app, "google_request", return_value={"access_token": "mock-token", "expires_in": 60, "token_type": "Bearer", "scope": app.SCOPE}) as google:
            status, _, location = self.request("GET", "/oauth/callback?state=" + query["state"][0] + "&code=mock-code")
            self.assertEqual((status, location), (303, "/preview/"))
            self.assertIn(b"code_verifier=", google.call_args.args[1])
        self.assertEqual(self.request("GET", "/oauth/callback?state=" + query["state"][0] + "&code=x")[0], 400)
        with patch.object(app, "google_request", return_value={"id": "mock"}) as google:
            self.assertEqual(self.post("/drive/upload", b'{"payload":{"data":"ciphertext"}}')[0], 200)
            self.assertIn(b"ciphertext", google.call_args.args[1])
            google.return_value = {}
            self.assertEqual(self.post("/drive/upload", b'{"payload":{"data":"ciphertext"}}')[0], 502)
        self.assertEqual(self.post("/drive/disconnect")[0], 200)
        self.assertEqual(self.post("/drive/upload", b'{}')[0], 401)

    def connect(self):
        self.request("GET", "/drive/status")
        next(iter(app.SESSIONS.values())).update(token="private-token", expires=time.time() + 60)

    @staticmethod
    def metadata(file_id="abc_123", modified="2025-01-02T00:00:00Z", size="12"):
        return {"id": file_id, "name": "files.locker", "mimeType": "application/octet-stream",
                "trashed": False, "modifiedTime": modified, "size": size}

    def test_list_and_download(self):
        self.connect()
        older = self.metadata("older", "2024-01-01T00:00:00Z", "9")
        newer = self.metadata()
        backup = {"payload": {"data": "encrypted"}, "version": 1}
        with patch.object(app, "drive_get", side_effect=[{"files": [older, newer]}, newer, backup]) as google:
            status, data, _ = self.post("/drive/list")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data), {"files": [{"id": "abc_123", "modifiedTime": newer["modifiedTime"], "size": 12},
                                                            {"id": "older", "modifiedTime": older["modifiedTime"], "size": 9}]})
            status, data, _ = self.post("/drive/download", b"abc_123")
            self.assertEqual((status, json.loads(data)), (200, backup))
            self.assertIn("alt=media", google.call_args.args[0])
            query = parse_qs(urlsplit(google.call_args_list[0].args[0]).query)
            self.assertEqual(query["pageSize"], ["50"])
            self.assertEqual(query["orderBy"], ["modifiedTime desc"])
            self.assertEqual(google.call_args.args[1], "private-token")

    def test_import_rejections_and_privacy(self):
        self.connect()
        for path in ("/drive/list", "/drive/download"):
            self.assertEqual(self.request("POST", path, Origin="http://evil.example", **{"X-Cryptofile": "1"})[0], 403)
            self.assertEqual(self.request("POST", path, Origin=app.ORIGIN)[0], 403)
        with patch.object(app, "drive_get") as google:
            self.assertEqual(self.post("/drive/list", b"x")[0], 413)
            self.assertEqual(self.post("/drive/download", b"x" * 257)[0], 413)
            self.assertEqual(self.post("/drive/download", b"../private")[0], 400)
            self.assertEqual(self.post("/drive/download", b"\xff")[0], 400)
            google.assert_not_called()
            for field, value in [("name", "other"), ("mimeType", "application/json"), ("trashed", True),
                                 ("id", "other"), ("size", str(app.MAX_BACKUP + 1))]:
                metadata = self.metadata()
                metadata[field] = value
                google.return_value = metadata
                self.assertEqual(self.post("/drive/download", b"abc_123")[0], 502)
            google.side_effect = OSError("private-token https://private.example/files/abc_123")
            status, data, _ = self.post("/drive/list")
            self.assertEqual(status, 502)
            self.assertNotIn(b"private", data)
            self.assertNotIn(b"private", self.request("GET", "/diagnostics")[1])
        next(iter(app.SESSIONS.values()))["expires"] = 0
        self.assertEqual(self.post("/drive/list")[0], 401)
        self.assertNotIn("token", next(iter(app.SESSIONS.values())))

    def test_network_response_is_capped_and_redirects_disabled(self):
        class Response(io.BytesIO):
            pass
        class Opener:
            def open(self, request, timeout):
                self.request = request
                return Response(b"x" * 11)
        opener = Opener()
        with patch.object(app, "build_opener", return_value=opener) as build:
            with self.assertRaises(ValueError):
                app.drive_get("https://www.googleapis.com/drive/v3/files", "private-token", 10)
            self.assertIsInstance(build.call_args.args[0], app.NoRedirect)
            self.assertEqual(opener.request.get_header("Authorization"), "Bearer private-token")

    def test_wrong_scope_does_not_connect(self):
        self.request("GET", "/drive/status")
        _, data, _ = self.post("/drive/start")
        state = parse_qs(urlsplit(json.loads(data)["url"]).query)["state"][0]
        self.assertEqual(self.request("GET", "/oauth/callback?state=%C3%A9&code=x")[0], 400)
        with patch.object(app, "google_request", return_value={"access_token": "mock-token", "expires_in": 60,
                                                               "token_type": "Bearer", "scope": "email"}):
            self.request("GET", "/oauth/callback?state=" + state + "&code=x")
        self.assertEqual(self.post("/drive/upload", b'{}')[0], 401)

    def test_diagnostics_are_bounded_allowlisted_and_local(self):
        with app.LOCK:
            app.DIAGNOSTICS.clear()
        app.diagnostic("token https://example.com private")
        for _ in range(110):
            app.diagnostic("upload_failed")
        self.assertEqual(self.request("GET", "/diagnostics")[0], 403)
        self.request("GET", "/drive/status")
        status, data, _ = self.request("GET", "/diagnostics")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["events"], ["upload_failed"] * 100)
        self.assertNotIn(b"token", data)
        self.assertEqual(self.request("GET", "/diagnostics", **{"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.post("/diagnostics/clear")[0], 200)
        self.assertEqual(json.loads(self.request("GET", "/diagnostics")[1])["events"], [])

    def test_oauth_failure_never_records_exception(self):
        self.request("GET", "/drive/status")
        _, data, _ = self.post("/drive/start")
        state = parse_qs(urlsplit(json.loads(data)["url"]).query)["state"][0]
        with patch.object(app, "google_request", side_effect=OSError("secret token https://private")):
            self.request("GET", "/oauth/callback?state=" + state + "&code=private")
        _, data, _ = self.request("GET", "/diagnostics")
        self.assertIn("authorization_failed", json.loads(data)["events"])
        self.assertNotIn(b"secret", data)
        self.assertNotIn(b"private", data)

    def test_reject_cross_origin_and_host(self):
        self.request("GET", "/drive/status")
        self.assertEqual(self.request("POST", "/drive/start", Origin="http://evil.example", **{"X-Cryptofile": "1"})[0], 403)
        self.assertEqual(self.request("POST", "/drive/start", Origin=app.ORIGIN)[0], 403)
        self.assertEqual(self.request("GET", "/drive/status", Host="evil.example")[0], 403)

    def test_expired_token_is_cleared(self):
        self.request("GET", "/drive/status")
        session = next(iter(app.SESSIONS.values()))
        session.update(token="expired", expires=0)
        _, data, _ = self.request("GET", "/drive/status")
        self.assertFalse(json.loads(data)["connected"])
        self.assertNotIn("token", session)

    def test_without_credentials(self):
        with patch.object(app, "credentials", return_value=None):
            _, data, _ = self.request("GET", "/drive/status")
            self.assertFalse(json.loads(data)["configured"])
            self.assertEqual(self.post("/drive/start")[0], 503)


if __name__ == "__main__":
    unittest.main()
