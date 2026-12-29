"""Offline tests for the optional localhost Drive flow."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import os
import sqlite3
from pathlib import Path
import tempfile
import json
import io
import time
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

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
        self.headers = response.headers
        data = response.read()
        if response.getheader("Set-Cookie"):
            self.cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        conn.close()
        return response.status, data, response.getheader("Location")

    def post(self, path, body=b""):
        return self.request("POST", path, body, Origin=app.ORIGIN, **{"X-Cryptofile": "1"})

    def enable_checkpoints(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ, CRYPTOFILE_BROWSER_CHECKPOINTS=directory.name)
        env.start()
        self.addCleanup(env.stop)
        self.assertTrue(json.loads(self.request("GET", "/drive/status")[1])["writerEnabled"])
        return Path(directory.name)

    def checkpoint(self, action, head="b" * 64, *, expected_remote=None, **extra):
        data = {"vault": "0" * 32, "header": "a" * 64, "head": head, "action": action, **extra}
        status, body, _ = self.request("POST", "/vault/checkpoint", json.dumps(data), Origin=app.ORIGIN,
                                       **{"X-Cryptofile": "1", "Content-Type": "application/json"})
        if status == 200:
            expected = {"ok": True}
            if expected_remote is not None:
                expected["remote"] = expected_remote
            self.assertEqual(json.loads(body), expected)
        return status

    def test_checkpoint_configuration(self):
        directory = self.enable_checkpoints()
        directory.chmod(0o755)
        for path in ("", directory, directory / "missing", app.WEB, app.WEB.parents[1]):
            os.environ["CRYPTOFILE_BROWSER_CHECKPOINTS"] = str(path)
            self.assertFalse(json.loads(self.request("GET", "/drive/status")[1])["writerEnabled"])
            self.assertEqual(self.checkpoint("pair"), 404)
        self.assertEqual(list(directory.iterdir()), [])

    def test_checkpoint_pair_and_advance(self):
        directory = self.enable_checkpoints()
        new = "c" * 64
        for action in ("check", "finish"):
            self.assertEqual(self.checkpoint(action), 409)
        for action in ("pair", "pair", "check"):
            self.assertEqual(self.checkpoint(action), 200)
        self.assertEqual(app.checkpoint_path().parent, directory.resolve())
        self.assertEqual(app.checkpoint_path().stat().st_mode & 0o077, 0)
        self.assertEqual(self.checkpoint("check", "B" * 64, header="A" * 64), 200)
        self.assertEqual(self.checkpoint("pair", new), 409)
        self.assertEqual(self.checkpoint("check", header=new), 409)
        self.assertEqual(self.checkpoint("prepare", new, next="d" * 64), 409)
        self.assertEqual(self.checkpoint("prepare", next=new), 200)
        for action in ("pair", "check", "finish"):
            self.assertEqual(self.checkpoint(action), 409)
        self.assertEqual(self.checkpoint("finish", new, header=new), 409)
        self.assertEqual(self.checkpoint("finish", "d" * 64), 409)
        for action in ("finish", "finish", "check"):
            self.assertEqual(self.checkpoint(action, new), 200)
        for action in ("pair", "check", "finish"):
            self.assertEqual(self.checkpoint(action), 409)

    def test_checkpoint_race(self):
        self.enable_checkpoints()
        self.assertEqual(self.checkpoint("pair"), 200)
        candidates = ["c" * 64, "d" * 64]
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda value: self.checkpoint("prepare", next=value), candidates))
        self.assertCountEqual(results, [200, 409])
        self.assertEqual(self.checkpoint("finish", candidates[results.index(409)]), 409)
        self.assertEqual(self.checkpoint("finish", candidates[results.index(200)]), 200)

    def test_remote_checkpoint(self):
        self.enable_checkpoints()
        old, local, pulled = (c * 64 for c in "bcd")
        self.assertEqual(self.checkpoint("pair"), 200)
        self.assertEqual(self.checkpoint("remote", expected_remote=old), 200)
        self.assertEqual(self.checkpoint("remote", next=old), 400)
        self.assertEqual(self.checkpoint("synced"), 400)
        self.assertEqual(self.checkpoint("pull"), 400)
        self.assertEqual(self.checkpoint("prepare", next=local), 200)
        self.assertEqual(self.checkpoint("remote"), 409)
        self.assertEqual(self.checkpoint("synced", next=old), 409)
        self.assertEqual(self.checkpoint("finish", local), 200)
        self.assertEqual(self.checkpoint("remote"), 409)
        self.assertEqual(self.checkpoint("remote", local, header=old), 409)
        self.assertEqual(self.checkpoint("remote", local, expected_remote=old), 200)
        self.assertEqual(self.checkpoint("synced", next=old), 409)
        self.assertEqual(self.checkpoint("synced", local, next=local), 409)
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.checkpoint("synced", local, next=old), range(2)))
        self.assertCountEqual(results, [200, 409])
        self.assertEqual(self.checkpoint("remote", local, expected_remote=local), 200)
        self.assertEqual(self.checkpoint("pull", local, next=pulled), 200)
        self.assertEqual(self.checkpoint("remote", local), 409)
        self.assertEqual(self.checkpoint("synced", local, next=local), 409)
        self.assertEqual(self.checkpoint("finish", old), 409)
        app.SESSIONS.clear()
        self.request("GET", "/drive/status")
        self.assertEqual(self.checkpoint("finish", pulled), 200)
        self.assertEqual(self.checkpoint("finish", pulled), 200)
        self.assertEqual(self.checkpoint("remote", pulled, expected_remote=pulled), 200)
        self.assertEqual(self.checkpoint("synced", pulled, next=local), 409)

    def test_checkpoint_migration_does_not_guess_remote(self):
        self.enable_checkpoints()
        path = app.checkpoint_path()
        path.touch(mode=0o600)
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        with db:
            db.execute("CREATE TABLE checkpoints (vault TEXT PRIMARY KEY, header TEXT, head TEXT, pending TEXT)")
            db.execute("INSERT INTO checkpoints VALUES (?, ?, ?, NULL)", ("0" * 32, "a" * 64, "b" * 64))
        self.assertEqual(self.checkpoint("pair"), 200)
        self.assertEqual(self.checkpoint("remote"), 409)
        self.assertEqual(self.checkpoint("synced", next="b" * 64), 409)
        self.assertEqual(self.checkpoint("pull", next="c" * 64), 409)
        self.assertEqual(self.checkpoint("prepare", next="c" * 64), 200)
        self.assertEqual(self.checkpoint("finish", "c" * 64), 200)
        self.assertEqual(self.checkpoint("remote", "c" * 64), 409)

    def test_checkpoint_invalid(self):
        directory = self.enable_checkpoints()
        path = "/vault/checkpoint"
        self.assertEqual(self.post(path, b"x" * 4097)[0], 413)
        self.assertEqual(self.post(path, b"{}")[0], 400)
        self.assertEqual(self.request("POST", path, Origin="https://example.org", **{"X-Cryptofile": "1"})[0], 403)
        for invalid in (b"{", b'{}', b'{"action":"pair","action":"check"}', b"[]", b"\xff"):
            self.assertEqual(self.request("POST", path, invalid, Origin=app.ORIGIN,
                                          **{"X-Cryptofile": "1", "Content-Type": "application/json"})[0], 400)
        for extra in ({"vault": "A" * 32}, {"vault": "a" * 31}, {"header": "z" * 64}, {"head": None},
                      {"next": "f" * 64}, {"unexpected": True}):
            self.assertEqual(self.checkpoint("pair", **extra), 400)
        self.assertEqual(self.checkpoint("reset"), 400)
        self.assertEqual(self.checkpoint("prepare"), 400)
        self.cookie = None
        self.assertEqual(self.checkpoint("pair"), 403)
        self.assertEqual(list(directory.iterdir()), [])

    def test_preview_assets(self):
        for path in ("/preview/", "/preview/index.html", "/preview/style.css",
                     "/preview/locker.mjs", "/preview/diagnostics.mjs", "/preview/crypto.mjs",
                     "/preview/manifest.webmanifest", "/preview/icon-192.png",
                     "/preview/icon-512.png", "/preview/sw.js", "/passkeys.mjs"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0], 200)

                self.assertEqual("'wasm-unsafe-eval'" in self.headers["Content-Security-Policy"],
                                 path in ("/preview/", "/preview/index.html"))

    def test_vault_assets(self):
        paths = [f"/vault/{name}.mjs" for name in ("drive", "storage", "pairing", "download", "unlock", "sync", "ui")]
        paths += ["/vault/pkg/vault_core.js", "/vault/pkg/vault_core_bg.wasm"]
        # Generated assets need not exist for the offline server tests.
        with patch.object(app.Path, "is_file", return_value=True), patch.object(app.Path, "read_bytes", return_value=b"asset"):
            for path in paths:
                self.assertEqual(self.request("GET", path)[:2], (200, b"asset"))
                self.assertEqual(self.headers["Content-Type"], "application/wasm" if path.endswith(".wasm") else "text/javascript")
                self.assertNotIn("wasm-unsafe-eval", self.headers["Content-Security-Policy"])
            for path in ("/vault/drive.test.mjs", "/vault/pkg/package.json", "/vault/../passkeys.mjs"):
                self.assertEqual(self.request("GET", path)[0], 404)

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
            status = 200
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

    def vault(self, path, method="GET", body=b"", content_type=""):
        return self.request("POST", "/drive/vault" + path, body, Origin=app.ORIGIN,
                            **{"X-Cryptofile": "1", "X-Vault-Method": method, "Content-Type": content_type})[:2]

    def test_vault_discovery(self):
        self.connect()
        files = "/drive/v3/files"
        with patch.object(app, "drive_get") as get, patch.object(app, "drive_bytes", return_value=b"data") as download:
            get.return_value = {"user": {"permissionId": "account", "other": "private"}}
            self.assertEqual(json.loads(self.vault("/drive/v3/about?fields=user(permissionId)")[1]),
                             {"user": {"permissionId": "account"}})
            get.return_value = {"files": [{"id": "offer"}]}
            pairing = ("?spaces=drive&pageSize=1&q=name+%3D+%27cf-pair-v1-offer%27+and+trashed+%3D+false"
                       "&orderBy=createdTime+desc&fields=files%28id%29%2CincompleteSearch")
            self.assertEqual(self.vault(files + pairing)[0], 200)
            self.assertEqual(self.vault(files + "/offer?alt=media"), (200, b"data"))
            self.assertEqual(download.call_args.args[1], 96 * 1024)
            folders = {"spaces": "drive", "pageSize": 100, "fields": "nextPageToken,incompleteSearch,files(id)",
                       "q": "trashed = false and mimeType = 'application/vnd.google-apps.folder' and "
                            "appProperties has { key='cryptofileVault' and value='" + "f" * 32 + "' }"}
            get.return_value = {"files": [{"id": "folder"}]}
            self.assertEqual(self.vault(files + "?" + urlencode(folders))[0], 200)
            self.assertEqual(self.vault(files + "/folder?alt=media")[0], 400)
            get.return_value = {"files": [{"id": "obj", "name": "a" * 64}, {"id": "other", "name": "files.locker"}]}
            query = ("?spaces=drive&pageSize=100&q=trashed+%3D+false+and+%28%27root%27+in+parents+or+%27folder%27+in+parents%29"
                     "&fields=nextPageToken%2CincompleteSearch%2Cfiles%28id%2Cname%29&pageToken=a%2Bb%2F%3D%26fields%3D%2A")
            self.assertEqual(json.loads(self.vault(files + query)[1])["files"], [{"id": "obj", "name": "a" * 64}])
            self.assertEqual(parse_qs(urlsplit(get.call_args.args[0]).query)["pageToken"], ["a+b/=&fields=*"])
            self.assertEqual(self.vault(files + "/other?alt=media")[0], 400)
            self.assertEqual(self.vault(files + "/obj?alt=media"), (200, b"data"))
            self.assertEqual(download.call_args.args[1], 4 * 1024 * 1024 + 54)
            self.assertEqual(self.headers["Cache-Control"], "no-store")

    def test_vault_folder_metadata(self):
        self.connect()
        path = "/drive/v3/files?"
        params = {"spaces": "drive", "pageSize": 100, "fields": "nextPageToken,incompleteSearch,files(appProperties)",
                  "q": "trashed = false and mimeType = 'application/vnd.google-apps.folder'"}
        props = {"cryptofileVault": "f" * 32}
        token = "a+b/=&fields=*"
        with patch.object(app, "drive_get") as get, patch.object(app, "drive_bytes") as download:
            for extra in ({"fields": "nextPageToken,incompleteSearch,files(id,appProperties)"},
                          {"q": "trashed = false"}, {"pageSize": 101}, {"pageToken": ""}, {"orderBy": "name"}):
                self.assertEqual(self.vault(path + urlencode({**params, **extra}))[0], 400)
            get.assert_not_called()
            get.return_value = {"files": [{}, {"appProperties": {"cryptofileVault": "F" * 32}},
                                          {"id": "folder", "appProperties": {**props, "other": "private"}}],
                                "nextPageToken": token, "private": True}
            self.assertEqual(json.loads(self.vault(path + urlencode(params))[1]),
                             {"files": [{"appProperties": props}], "nextPageToken": token})
            self.assertEqual(self.vault("/drive/v3/files/folder?alt=media")[0], 400)
            download.assert_not_called()
            get.return_value = {"files": []}
            self.assertEqual(self.vault(path + urlencode({**params, "pageToken": token}))[0], 200)
            self.assertEqual(parse_qs(urlsplit(get.call_args.args[0]).query)["pageToken"], [token])
            for page in ({"files": [], "incompleteSearch": True}, {"files": [{}] * 101},
                         {"files": [], "nextPageToken": ""}, {"files": [{"appProperties": []}]}):
                get.return_value = page
                self.assertEqual(self.vault(path + urlencode(params))[0], 502)

    def test_vault_reply_ownership(self):
        self.connect()
        files = "/drive/v3/files"
        upload = "/upload" + files + "?uploadType=multipart&fields=id"
        boundary = "cf-" + "1" * 32
        mime = "multipart/related; boundary=" + boundary
        body = (f'--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'
                '{"id":"new","name":"cf-pair-v1-' + 'f' * 64 + '"}\r\n'
                f'--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n').encode()
        body += bytes(range(32)) + f'\r\n--{boundary}--\r\n'.encode()
        with patch.object(app, "drive_bytes") as network:
            self.assertEqual(self.vault(upload, "POST", body, mime)[0], 400)
            network.assert_not_called()
            network.return_value = b'{"ids":["new"]}'
            self.assertEqual(self.vault(files + "/generateIds?count=1")[0], 200)
            self.assertEqual(self.vault(files + "/new", "DELETE")[0], 400)
            for invalid in (body.replace(b"f" * 64, b"offer"), body.replace(b"\x00", b""),
                            body.replace(b"\x00", b"xx"), body.replace(b'"new"', b'"new","parents":[]')):
                self.assertEqual(self.vault(upload, "POST", invalid, mime)[0], 400)
            self.assertEqual(network.call_count, 1)
            network.return_value = b'{"id":"other"}'
            self.assertEqual(self.vault(upload, "POST", body, mime)[0], 502)
            self.assertEqual(self.vault(files + "/other", "DELETE")[0], 400)
            network.return_value = b'{"id":"new"}'
            self.assertEqual(self.vault(upload, "POST", body, mime)[0], 200)
            self.assertEqual(self.vault(upload, "POST", body, mime)[0], 400)
            owner = self.cookie
            self.cookie = None
            self.request("GET", "/drive/status")
            app.SESSIONS[self.cookie.split("=", 1)[1]].update(token="second", expires=time.time() + 60)
            self.assertEqual(self.vault(files + "/new", "DELETE")[0], 400)
            self.cookie = owner
            network.side_effect = app.URLError("private-token")
            self.assertEqual(self.vault(files + "/new", "DELETE")[0], 502)
            network.side_effect = None
            network.return_value = b""
            self.assertEqual(self.vault(files + "/new", "DELETE"), (204, b""))
            self.assertEqual(network.call_args.args[0].get_method(), "DELETE")
            self.assertEqual(self.vault(files + "/new", "DELETE")[0], 400)

    def test_header_discovery(self):
        self.connect()
        prefix = "cf-header-v1-" + "a" * 32 + "-"
        name = prefix + "b" * 64
        parents = "trashed = false and ('root' in parents or 'folder' in parents)"
        query = parents + f" and name contains '{prefix}'"
        params = {"spaces": "drive", "pageSize": 100, "fields": "nextPageToken,incompleteSearch,files(id,name)",
                  "q": query, "pageToken": "next"}
        path = "/drive/v3/files"
        with patch.object(app, "drive_get") as get, patch.object(app, "drive_bytes", return_value=b"header") as send:
            for bad in (query.replace(prefix, prefix.upper()), query + " or trashed = true",
                        query.replace(parents, "trashed = false"), query.replace(prefix, "cf-header-v1-")):
                self.assertEqual(self.vault(path + "?" + urlencode({**params, "q": bad}))[0], 400)
            get.assert_not_called()
            item = {"id": "header", "name": name}
            get.return_value = {"files": [item, {"id": "bad", "name": name + "a"},
                                           {"id": "foreign", "name": name.replace("a" * 32, "c" * 32)},
                                           {"id": "object", "name": "f" * 64}]}
            self.assertEqual(json.loads(self.vault(path + "?" + urlencode(params))[1]), {"files": [item]})
            for remote in ("bad", "foreign", "object", "folder"):
                self.assertEqual(self.vault(f"{path}/{remote}?alt=media")[0], 400)
            get.return_value = {"files": [item]}
            self.assertEqual(json.loads(self.vault(path + "?" + urlencode({**params, "q": parents}))[1]), {"files": []})
            self.assertEqual(self.vault(path + "/header?alt=media"), (200, b"header"))
            self.assertEqual(send.call_args.args[1], 24576)
            self.assertEqual(self.vault(path + "/header", "DELETE")[0], 400)

    def test_header_upload(self):
        self.connect()
        vault, digest = "a" * 32, "b" * 64
        target = f"/drive/vault/headers/{vault}/{digest}"
        body = bytes(24576)
        headers = {"X-Cryptofile": "1", "X-Vault-Method": "POST", "X-Vault-Account": "account",
                   "Content-Type": "application/octet-stream", "Origin": app.ORIGIN}

        def upload(path=target, data=body, **changes):
            return self.request("POST", path, data, **(headers | changes))[0]

        with patch.object(app, "drive_get") as get, patch.object(app, "drive_bytes") as send:
            self.assertEqual(upload(), 400)
            get.return_value = {"user": {"permissionId": "account"}}
            self.assertEqual(self.vault("/drive/v3/about?fields=user(permissionId)")[0], 200)
            get.reset_mock()
            for path in (target + "?x", target.replace(vault, vault.upper()), target.replace(digest, digest[:-1]),
                         target.replace("headers", "objects")):
                self.assertEqual(upload(path, bytes(54)), 400)
            self.assertEqual(upload(data=b""), 400)
            self.assertEqual(upload(data=body + b"x"), 413)
            self.assertEqual(upload(**{"X-Vault-Account": "other"}), 400)
            get.assert_not_called()
            send.assert_not_called()
            get.side_effect = [{"files": [{"id": "folder"}]}, {"ids": ["fresh"]}]
            send.side_effect = [b'{"id":"fresh"}', body]
            self.assertEqual(upload(), 200)
            request = send.call_args.args[0]
            self.assertEqual(json.loads(request.data.split(b"\r\n")[3]),
                             {"name": f"cf-header-v1-{vault}-{digest}", "parents": ["folder"], "id": "fresh"})
            self.assertIn(body, request.data)
            self.assertEqual(self.request("POST", "/drive/vault/drive/v3/files/fresh?alt=media",
                                          **(headers | {"X-Vault-Method": "GET", "X-Vault-Account": "other"}))[0], 400)
            self.assertEqual(self.vault("/drive/v3/files/fresh?alt=media"), (200, body))
            self.assertEqual(send.call_args.args[1], 24576)
            self.assertEqual(self.vault("/drive/v3/files/fresh", "DELETE")[0], 400)

    def test_vault_upload(self):
        self.connect()
        vault = "a" * 32
        path = "/drive/vault/objects/" + vault + "/"
        body = b"vault-chunk-v1" + bytes(40)
        headers = {"X-Cryptofile": "1", "X-Vault-Method": "POST", "X-Vault-Account": "account",
                   "Content-Type": "application/octet-stream", "Origin": app.ORIGIN}
        name = "b" * 64
        head = "cf-head-v1-" + "c" * 64 + "-" + name

        def upload(target=path + name, data=body, **changes):
            return self.request("POST", target, data, **(headers | changes))[0]

        with patch.object(app, "drive_get") as get, patch.object(app, "drive_bytes") as send:
            self.assertEqual(upload(), 400)
            get.return_value = {"user": {"permissionId": "account"}}
            self.assertEqual(self.vault("/drive/v3/about?fields=user(permissionId)")[0], 200)
            get.reset_mock()
            for bad in (path + name.upper(), path + head[:-1], path + name + "?fields=id", path + "../x",
                        path.replace(vault, "root") + name, path + "cf-pair-v1-" + name):
                self.assertEqual(upload(bad), 400)
            for key, value in (("Content-Type", "text/plain"), ("X-Vault-Account", "other"), ("X-Vault-Method", "PUT")):
                self.assertEqual(upload(**{key: value}), 400)
            self.assertEqual(upload(Origin="http://other"), 403)
            self.assertEqual(upload(**{"X-Cryptofile": "0"}), 403)
            self.assertEqual(upload(data=body[:-1]), 400)
            self.assertEqual(upload(data=bytes(54)), 400)
            with patch.object(app, "OBJECT_LIMIT", 54):
                self.assertEqual(upload(data=body + b"x"), 413)
            get.assert_not_called()
            send.assert_not_called()
            get.side_effect = [{"files": [{"id": "z"}, {"id": "a"}]}, {"ids": ["fresh"]},
                               {"files": []}, {"ids": ["announcement"]}]
            send.side_effect = [b'{"id":"fresh"}', b'{"id":"folder"}', b'{"id":"announcement"}']
            self.assertEqual(upload(), 200)
            self.assertEqual(upload(path + head), 200)
            first, folder, last = [call.args[0] for call in send.call_args_list]
            self.assertEqual(json.loads(folder.data), {"name": "Cryptofile", "mimeType": "application/vnd.google-apps.folder",
                                                       "appProperties": {"cryptofileVault": vault}})
            send.side_effect = [body, body]
            for req, parent, label in ((first, "a", name), (last, "folder", head)):
                self.assertEqual(req.get_method(), "POST")
                self.assertEqual(req.full_url, "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id")
                meta = json.loads(req.data.split(b"\r\n")[3])
                self.assertEqual(meta["parents"], [parent])
                self.assertEqual(meta["name"], label)
                self.assertIn(body, req.data)
                target = "/drive/v3/files/" + meta["id"]
                self.assertEqual(self.vault(target + "?alt=media"), (200, body))
                read, limit = send.call_args.args
                self.assertEqual(read.get_method(), "GET")
                self.assertEqual(read.full_url, "https://www.googleapis.com" + target + "?alt=media")
                self.assertEqual(limit, app.OBJECT_LIMIT)
                self.assertEqual(self.vault(target, "DELETE")[0], 400)
            get.side_effect = [{"files": [], "nextPageToken": "more"}, {"files": [{"id": "a"}]}, {"ids": ["failed"]}]
            send.side_effect = [b'{"id":"wrong"}']
            self.assertEqual(upload(), 502)
            self.assertEqual(upload(), 502)
            for file_id in ("failed", "wrong"):
                self.assertEqual(self.vault("/drive/v3/files/" + file_id + "?alt=media")[0], 400)
            get.side_effect = [{"files": [{"id": "a"}]}, {"ids": ["fresh"]}]
            self.assertEqual(upload(), 502)
            self.assertEqual(send.call_count, 6)
            get.reset_mock()
            with patch.object(app, "MEDIA_LIMIT", 2):
                self.assertEqual(upload(), 502)
            get.assert_not_called()

    def test_vault_rejections(self):
        about = "/drive/v3/about?fields=user(permissionId)"
        self.assertEqual(self.vault(about)[0], 403)
        self.connect()
        with patch.object(app, "build_opener") as build:
            for path in (about + "&fields=*", "/drive/v3/files?fields=*", "/drive/v3/files/unknown?alt=media",
                         "/drive/v3/files/generateIds?count=2", "//evil.example", "/drive/v3/files/../about?fields=user(permissionId)"):
                self.assertEqual(self.vault(path)[0], 400)
            self.assertEqual(self.vault(about, "PUT")[0], 400)
            self.assertEqual(self.vault(about, "GET", b"x")[0], 400)
            self.assertEqual(self.vault(about, "POST", b"x" * 4097)[0], 413)
            build.assert_not_called()
            build.return_value.open.side_effect = app.URLError("private-token")
            status, data = self.vault(about)
            self.assertEqual(status, 502)
            self.assertNotIn(b"private-token", data)
            self.assertIsInstance(build.call_args.args[0], app.NoRedirect)
            self.assertEqual(build.return_value.open.call_args.args[0].host, "www.googleapis.com")
        self.post("/drive/disconnect")
        self.assertEqual(self.vault(about)[0], 401)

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
