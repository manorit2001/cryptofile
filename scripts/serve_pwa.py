"""Serve the local Cryptofile PWA on a stable, loopback-only origin."""
from collections import deque
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime
from http.cookies import CookieError, SimpleCookie
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.parse import parse_qs, urlencode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

WEB = Path(__file__).resolve().parents[1] / "client/web"
PORT = 8787
STATIC_TYPES = {
    "/preview/index.html": "text/html; charset=utf-8",
    "/preview/style.css": "text/css",
    "/preview/locker.mjs": "text/javascript",
    "/preview/diagnostics.mjs": "text/javascript",
    "/preview/crypto.mjs": "text/javascript",
    "/preview/sw.js": "text/javascript",
    "/preview/manifest.webmanifest": "application/manifest+json",
    "/preview/icon-192.png": "image/png",
    "/preview/icon-512.png": "image/png",
    "/passkeys.mjs": "text/javascript",
}

ORIGIN = f"http://localhost:{PORT}"
REDIRECT = ORIGIN + "/oauth/callback"
SCOPE = "https://www.googleapis.com/auth/drive.file"
SESSIONS = {}
LOCK = threading.RLock()
DIAGNOSTICS = deque(maxlen=100)
MAX_BACKUP = 32 * 1024 * 1024
DRIVE_ID = re.compile(r"[A-Za-z0-9_-]{1,256}\Z")
DIAGNOSTIC_EVENTS = frozenset({"authorization_failed", "upload_failed", "disconnect_failed"})

def diagnostic(event):
    if event in DIAGNOSTIC_EVENTS:
        with LOCK:
            DIAGNOSTICS.append(event)


def credentials():
    path = os.environ.get("CRYPTOFILE_GOOGLE_OAUTH_CLIENT")
    if not path:
        return None
    try:
        path = Path(path).resolve(strict=True)
        if path.is_relative_to(Path(__file__).resolve().parents[1]):
            return None
        data = json.loads(path.read_text())["web"]
        if not isinstance(data["client_id"], str) or not data["client_id"] or not isinstance(data["client_secret"], str) or not data["client_secret"]:
            return None
        return data
    except (OSError, ValueError, KeyError, TypeError):
        return None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def google_request(url, data, headers):
    with build_opener(NoRedirect()).open(Request(url, data=data, headers=headers, method="POST"), timeout=30) as response:
        return json.loads(response.read(65537))


def drive_get(url, token, limit):
    request = Request(url, headers={"Authorization": "Bearer " + token}, method="GET")
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError()
    return json.loads(body)


def backup_metadata(item):
    if not isinstance(item, dict) or item.get("name") != "files.locker" or item.get("mimeType") != "application/octet-stream" or item.get("trashed") is not False:
        raise ValueError()
    file_id, modified, size = item.get("id"), item.get("modifiedTime"), item.get("size")
    if not isinstance(file_id, str) or not DRIVE_ID.fullmatch(file_id) or not isinstance(modified, str) or not isinstance(size, str) or not size.isascii() or not size.isdecimal() or len(size) > 10:
        raise ValueError()
    size = int(size)
    if size > MAX_BACKUP:
        raise ValueError()
    timestamp = datetime.fromisoformat(modified.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError()
    return {"id": file_id, "modifiedTime": modified, "size": size}, timestamp.timestamp()


class App(BaseHTTPRequestHandler):
    def session(self):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            key = cookie["cryptofile_session"].value
        except (CookieError, KeyError, ValueError):
            return None
        return SESSIONS.get(key)

    def json_response(self, status, data, cookie=None):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie:
            self.send_header("Set-Cookie", f"cryptofile_session={cookie}; HttpOnly; SameSite=Lax; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized_host(self):
        return self.headers.get_all("Host") == [f"localhost:{PORT}"]

    def do_POST(self):
        if not self.authorized_host() or self.headers.get_all("Origin") != [ORIGIN] or self.headers.get_all("X-Cryptofile") != ["1"]:
            return self.send_error(403)
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            return self.send_error(400)
        path = urlsplit(self.path).path
        try:
            length = int(self.headers["Content-Length"])
            limit = 0 if path == "/drive/list" else 256 if path == "/drive/download" else MAX_BACKUP
            if length < 0 or length > limit:
                return self.send_error(413)
        except ValueError:
            return self.send_error(400)
        body = self.rfile.read(length)
        with LOCK:
            session = self.session()
            if session is None:
                if urlsplit(self.path).path == "/drive/disconnect":
                    diagnostic("disconnect_failed")
                return self.send_error(403)
            path = urlsplit(self.path).path
            if path == "/diagnostics/clear":
                DIAGNOSTICS.clear()
                return self.json_response(200, {"cleared": True})
            if path == "/drive/disconnect":
                session.clear()
                return self.json_response(200, {"connected": False})
            if path == "/drive/start":
                config = credentials()
                if not config:
                    diagnostic("authorization_failed")
                    return self.json_response(503, {"error": "Drive is not configured"})
                verifier = secrets.token_urlsafe(64)
                state = secrets.token_urlsafe(32)
                session.clear()
                session.update(state=state, verifier=verifier, started=time.time())
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                url = "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode({
                    "client_id": config["client_id"], "redirect_uri": REDIRECT,
                    "response_type": "code", "scope": SCOPE, "state": state,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                })
                return self.json_response(200, {"url": url})
            if path in ("/drive/list", "/drive/download"):
                if session.get("expires", 0) <= time.time() or not session.get("token"):
                    session.clear()
                    return self.json_response(401, {"error": "Drive session expired"})
                try:
                    token = session["token"]
                    fields = "id,name,mimeType,trashed,modifiedTime,size"
                    if path == "/drive/list":
                        query = urlencode({"q": "name = 'files.locker' and trashed = false and mimeType = 'application/octet-stream'", "fields": "files(" + fields + ")", "pageSize": 50, "orderBy": "modifiedTime desc"})
                        result = drive_get("https://www.googleapis.com/drive/v3/files?" + query, token, 65536)
                        if not isinstance(result, dict) or not isinstance(result.get("files"), list) or len(result["files"]) > 50:
                            raise ValueError()
                        files = []
                        for item in result["files"]:
                            try:
                                files.append(backup_metadata(item))
                            except (ValueError, TypeError, OverflowError):
                                continue
                        files.sort(key=lambda item: item[1], reverse=True)
                        return self.json_response(200, {"files": [item[0] for item in files]})
                    try:
                        file_id = body.decode("ascii")
                    except UnicodeDecodeError:
                        return self.json_response(400, {"error": "Invalid file ID"})
                    if not DRIVE_ID.fullmatch(file_id):
                        return self.json_response(400, {"error": "Invalid file ID"})
                    url = "https://www.googleapis.com/drive/v3/files/" + file_id
                    metadata = drive_get(url + "?" + urlencode({"fields": fields}), token, 65536)
                    info, _ = backup_metadata(metadata)
                    if info["id"] != file_id:
                        raise ValueError()
                    backup = drive_get(url + "?alt=media", token, MAX_BACKUP)
                    if not isinstance(backup, dict) or not isinstance(backup.get("payload"), dict):
                        raise ValueError()
                    return self.json_response(200, backup)
                except (UnicodeDecodeError, ValueError, TypeError, OverflowError, KeyError, HTTPError, URLError, OSError):
                    return self.json_response(502, {"error": "Drive request failed"})
            if path == "/drive/upload":
                if session.get("expires", 0) <= time.time():
                    session.clear()
                    diagnostic("upload_failed")
                    return self.json_response(401, {"error": "Drive session expired"})
                try:
                    data = json.loads(body)
                    if not isinstance(data, dict) or not isinstance(data.get("payload"), dict):
                        raise ValueError()
                    boundary = secrets.token_hex(24)
                    metadata = json.dumps({"name": "files.locker", "mimeType": "application/octet-stream"}).encode()
                    payload = (b"--" + boundary.encode() + b"\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + metadata +
                               b"\r\n--" + boundary.encode() + b"\r\nContent-Type: application/octet-stream\r\n\r\n" + body +
                               b"\r\n--" + boundary.encode() + b"--\r\n")
                    result = google_request("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id", payload,
                                   {"Authorization": "Bearer " + session["token"], "Content-Type": "multipart/related; boundary=" + boundary})
                    if not isinstance(result, dict) or not isinstance(result.get("id"), str) or not result["id"]:
                        raise ValueError()
                    return self.json_response(200, {"uploaded": True})
                except (ValueError, KeyError, HTTPError, URLError, OSError):
                    diagnostic("upload_failed")
                    return self.json_response(502, {"error": "Upload failed"})
            return self.send_error(404)


    def do_GET(self):
        if not self.authorized_host():
            return self.send_error(403)
        path = urlsplit(self.path).path
        if path == "/diagnostics":
            if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
                return self.send_error(403)
            with LOCK:
                if self.session() is None:
                    return self.send_error(403)
                return self.json_response(200, {"events": list(DIAGNOSTICS)})
        if path == "/drive/status":
            if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
                return self.send_error(403)
            with LOCK:
                session = self.session()
                key = None
                if session is None:
                    key = secrets.token_urlsafe(32)
                    session = SESSIONS[key] = {}
                if session.get("token") and session.get("expires", 0) <= time.time():
                    session.clear()
                return self.json_response(200, {"configured": bool(credentials()), "connected": bool(session.get("token"))}, key)
        if path == "/oauth/callback":
            with LOCK:
                session = self.session()
                params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                valid = (session and session.get("state") and 0 <= time.time() - session["started"] < 300
                         and len(params.get("state", [])) == 1 and params["state"][0].isascii()
                         and secrets.compare_digest(params["state"][0], session["state"]))
                if not valid:
                    diagnostic("authorization_failed")
                    return self.send_error(400)
                verifier = session.get("verifier")
                session.clear()
                config = credentials()
                if config and len(params.get("code", [])) == 1 and params["code"][0] and "error" not in params:
                    try:
                        result = google_request("https://oauth2.googleapis.com/token", urlencode({"code": params["code"][0], "client_id": config["client_id"], "client_secret": config["client_secret"], "redirect_uri": REDIRECT, "grant_type": "authorization_code", "code_verifier": verifier}).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
                        token, expires = result["access_token"], int(result["expires_in"])
                        if (not isinstance(token, str) or not token or not 0 < expires <= 86400
                                or result.get("token_type", "").lower() != "bearer"
                                or result.get("scope", "").split() != [SCOPE]):
                            raise ValueError()
                        generation = secrets.token_urlsafe(16)
                        session.update(token=token, expires=time.time() + expires, generation=generation)
                        def expire():
                            with LOCK:
                                if session.get("generation") == generation:
                                    session.clear()
                        timer = threading.Timer(expires, expire)
                        timer.daemon = True
                        timer.start()
                    except (ValueError, KeyError, TypeError, AttributeError, HTTPError, URLError, OSError):
                        diagnostic("authorization_failed")
                else:
                    diagnostic("authorization_failed")
                self.send_response(303)
                self.send_header("Location", "/preview/")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                return
        if path in ("/", "/preview"):
            self.send_response(302)
            self.send_header("Location", "/preview/")
            self.end_headers()
            return
        if path == "/preview/":
            path += "index.html"
        if path not in STATIC_TYPES:
            return self.send_error(404)
        file = WEB / path[1:]
        if file.resolve() != file or not file.is_file():
            return self.send_error(404)
        body = file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", STATIC_TYPES[path])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; "
                         "style-src 'self'; img-src 'self'; manifest-src 'self'; "
                         "worker-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        # Avoid keeping request URLs in terminal logs.
        pass


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", PORT), App) as server:
        print(f"Cryptofile: http://localhost:{PORT}/preview/", flush=True)
        server.serve_forever()
