"""Exercise the loopback Drive handoff through separate server processes."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

SCRIPT = Path(__file__).with_name("fixture_drive.py")
FILES = "/drive/v3/files"


class DriveExchange(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "drive"
        self.command = [sys.executable, SCRIPT, "--exchange", self.directory]

    def start(self):
        self.process = subprocess.Popen(self.command, stdout=subprocess.PIPE)
        self.addCleanup(self.process.stdout.close)
        self.addCleanup(self.process.wait, timeout=5)
        self.addCleanup(self.process.kill)
        self.base = f"http://127.0.0.1:{int(self.process.stdout.readline())}"

    def request(self, path, data=None, method=None, **headers):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        if path != "/shutdown":
            headers["Authorization"] = "Bearer fixture"
        url = path if path.startswith(self.base) else self.base + path
        with urlopen(Request(url, data, headers, method=method), timeout=5) as response:
            body = response.read()
            if response.getheader("Location"):
                return response.getheader("Location")
            return body if path.endswith("alt=media") else json.loads(body)

    def test_handoff(self):
        self.start()
        folder = self.request(FILES, {
            "name": "Cryptofile", "mimeType": "application/vnd.google-apps.folder",
            "appProperties": {"cryptofileVault": "a" * 32},
        })["id"]
        remote = self.request(FILES + "/generateIds")["ids"][0]
        meta = {"id": remote, "name": "b" * 64, "parents": [folder]}
        data = os.urandom(128)
        location = self.request("/upload" + FILES + "?uploadType=resumable", meta,
                                **{"X-Upload-Content-Length": "128"})
        self.request(location, data, "PUT", **{"Content-Range": "bytes 0-127/128"})
        reserved = self.request(FILES + "/generateIds")["ids"][0]
        self.process.kill()
        self.process.wait(timeout=5)
        state = self.directory / "state.json"
        self.assertEqual(list(self.directory.iterdir()), [state])
        self.assertNotIn(b"Bearer", state.read_bytes())
        self.start()
        self.assertEqual(self.request(f"{FILES}/{remote}?alt=media"), data)
        self.assertEqual(self.request(FILES + "?q=all&pageSize=2")["files"][0], meta)
        self.assertGreater(int(self.request(FILES + "/generateIds")["ids"][0]), int(reserved))
        self.assertEqual(self.request("/shutdown", b""), {})
        self.assertEqual(self.process.wait(timeout=5), 0)

    def test_invalid_input(self):
        self.start()
        with self.assertRaises(HTTPError) as error:
            self.request(FILES, {"name": "../private"})
        self.assertEqual(error.exception.code, 400)
        self.request("/shutdown", b"")
        self.process.wait(timeout=5)
        state = self.directory / "state.json"
        state.write_text('{"nextId": 1, "files": [[{}, "!"]]}')
        self.assertNotEqual(subprocess.run(self.command, check=False, capture_output=True, timeout=5).returncode, 0)

    def test_ephemeral_mode(self):
        self.command = self.command[:2]
        self.start()
        with self.assertRaises(HTTPError) as error:
            self.request("/shutdown", b"")
        self.assertEqual(error.exception.code, 401)
        self.assertEqual(self.request(FILES + "/generateIds"), {"ids": ["1"]})
        self.assertFalse(self.directory.exists())


if __name__ == "__main__":
    unittest.main()
