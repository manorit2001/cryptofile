"""Serve the local Cryptofile PWA on a stable, loopback-only origin."""
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from collections import deque
from contextlib import closing
from datetime import datetime
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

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
    **{f"/vault/{name}.mjs": "text/javascript" for name in
       ("drive", "storage", "pairing", "download", "unlock", "sync", "ui")},
    "/vault/pkg/vault_core.js": "text/javascript",
    "/vault/pkg/vault_core_bg.wasm": "application/wasm",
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
    return json.loads(drive_bytes(request, limit))


def drive_bytes(request, limit):
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        if response.status not in {"GET": (200,), "POST": (200, 201), "DELETE": (204,)}[request.get_method()]:
            raise ValueError()
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError()
    return body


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


VAULT_PREFIX = "/drive/vault"
FILES = "/drive/v3/files"
VAULT_ID = re.compile(r"[A-Za-z0-9_-]{1,2048}")
MEDIA_LIMIT = 131072
OBJECT_LIMIT = 4 * 1024 * 1024 + 54
MAILBOX_LIMIT = 96 * 1024
HEADER_LIMIT = 24576
HEADER_PATH = re.compile(VAULT_PREFIX + r"/headers/([a-f0-9]{32})/([a-f0-9]{64})")
OBJECT_PATH = re.compile(VAULT_PREFIX + r"/objects/([a-f0-9]{32})/((?:cf-head-v1-[a-f0-9]{64}-)?[a-f0-9]{64})")


PAGE_TOKEN = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,2048}")
VAULT_FIELDS = "nextPageToken,incompleteSearch,files(appProperties)"


def vault_list(params):
    query = params.get("q", "")
    if params == {"spaces": "drive", "pageSize": "1", "q": query, "orderBy": "createdTime desc",
                  "fields": "files(id),incompleteSearch"} and re.fullmatch(
            r"name = 'cf-pair-v1-(offer|[0-9a-f]{64})' and trashed = false", query):
        return MAILBOX_LIMIT
    expected = {"spaces": "drive", "pageSize": "100", "q": query,
                "fields": "nextPageToken,incompleteSearch,files(id)"}
    if params == expected and re.fullmatch(
            r"trashed = false and mimeType = 'application/vnd\.google-apps\.folder' and "
            r"appProperties has \{ key='cryptofileVault' and value='[a-f0-9]{32}' \}", query):
        return 0  # Folder IDs are never media.
    if "pageToken" in params:
        token = params["pageToken"]
        if not PAGE_TOKEN.fullmatch(token):
            return None
        expected["pageToken"] = token
    expected["fields"] = VAULT_FIELDS
    if params == expected and query == "trashed = false and mimeType = 'application/vnd.google-apps.folder'":
        return 0
    expected["fields"] = "nextPageToken,incompleteSearch,files(id,name)"
    parents = r" and \('root' in parents(?: or '[A-Za-z0-9_-]{1,2048}' in parents){0,100}\)"
    if params == expected:
        if re.fullmatch(r"trashed = false(?:" + parents + r")?", query):
            return OBJECT_LIMIT
        if re.fullmatch("trashed = false" + parents + r" and name contains 'cf-header-v1-[a-f0-9]{32}-'", query):
            return HEADER_LIMIT
    return None


def vault_request(session, target, method, body, content_type):
    path, _, query = target.partition("?")
    try:
        pairs = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=5, errors="strict") if query else {}
    except ValueError:
        return None
    if any(len(values) != 1 for values in pairs.values()) or (method != "POST" and body):
        return None
    params = {key: values[0] for key, values in pairs.items()}
    url = "https://www.googleapis.com" + path + ("?" + urlencode(params) if params else "")
    token = session["token"]
    headers = {"Authorization": "Bearer " + token}
    media = session.setdefault("vault_media", {})
    pending = session.setdefault("vault_pending", set())
    owned = session.setdefault("vault_owned", set())
    if method == "GET" and path == "/drive/v3/about" and params == {"fields": "user(permissionId)"}:
        about = drive_get(url, token, 65536)
        account = about["user"]["permissionId"]
        if "error" in about or not VAULT_ID.fullmatch(account):
            raise ValueError()
        session["vault_account"] = account
        return {"user": {"permissionId": account}}
    if method == "GET" and path == FILES + "/generateIds" and params == {"count": "1"}:
        if len(pending) + len(owned) >= 100:
            return None
        ids = drive_get(url, token, 65536)["ids"]
        if not isinstance(ids, list) or len(ids) != 1 or not VAULT_ID.fullmatch(ids[0]):
            raise ValueError()
        pending.add(ids[0])
        return {"ids": ids}
    if method == "GET" and path == FILES:
        limit = vault_list(params)
        if limit is None:
            return None
        page = drive_get(url, token, 16384 if limit == MAILBOX_LIMIT else 65536)
        files = page["files"]
        if "error" in page or not isinstance(files, list) or len(files) > int(params["pageSize"]) or page.get("incompleteSearch", False) is not False:
            raise ValueError()
        visible = []
        if params["fields"] == VAULT_FIELDS:
            result = {"files": visible}
            if "nextPageToken" in page:
                token_value = page["nextPageToken"]
                if not PAGE_TOKEN.fullmatch(token_value):
                    raise ValueError()
                result["nextPageToken"] = token_value
            for item in files:
                if not isinstance(item, dict) or not isinstance(item.get("appProperties", {}), dict):
                    raise ValueError()  # noqa: TRY004 - Invalid JSON structure is a value error.
                vault = item.get("appProperties", {}).get("cryptofileVault")
                if isinstance(vault, str) and re.fullmatch(r"[a-f0-9]{32}", vault):
                    visible.append({"appProperties": {"cryptofileVault": vault}})
            return result
        if limit == HEADER_LIMIT:
            prefix = params["q"].split("'")[-2]
        for item in files:
            if not VAULT_ID.fullmatch(item["id"]):
                raise ValueError()
            if limit == HEADER_LIMIT and not re.fullmatch(prefix + r"[a-f0-9]{64}", item["name"]):
                continue
            if limit == OBJECT_LIMIT and not re.fullmatch(r"(?:cf-head-v1-[a-f0-9]{64}-)?[a-f0-9]{64}", item["name"]):
                continue
            if limit:
                if len(media) >= MEDIA_LIMIT and item["id"] not in media:
                    raise ValueError()
                media[item["id"]] = limit
            visible.append(item)
        return {**page, "files": visible}
    if path.startswith(FILES + "/"):
        file_id = path[len(FILES) + 1:]
        if method == "GET" and params == {"alt": "media"} and file_id in media:
            return drive_bytes(Request(url, headers=headers), media[file_id])
        if method == "DELETE" and not params and file_id in owned:
            drive_bytes(Request(url, headers=headers, method="DELETE"), 0)
            owned.remove(file_id)
            return b""
    if method == "POST" and path == "/upload" + FILES and params == {"uploadType": "multipart", "fields": "id"}:
        match = re.fullmatch(
            rb'--(cf-[a-f0-9]{32})\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'
            rb'\{"id":"([A-Za-z0-9_-]{1,2048})","name":"cf-pair-v1-[a-f0-9]{64}"\}\r\n'
            rb'--\1\r\nContent-Type: application/octet-stream\r\n\r\n.{32}\r\n--\1--\r\n', body, re.DOTALL)
        if not match or content_type != "multipart/related; boundary=" + match[1].decode():
            return None
        file_id = match[2].decode()
        if file_id not in pending:
            return None
        headers["Content-Type"] = content_type
        result = json.loads(drive_bytes(Request(url, data=body, headers=headers), 65536))
        if result["id"] != file_id:
            raise ValueError()
        pending.remove(file_id)
        owned.add(file_id)
        return {"id": file_id}
    return None


def upload_object(session, vault, name, body, limit):
    media = session.setdefault("vault_media", {})
    if len(media) >= MEDIA_LIMIT:
        raise ValueError()
    base = "https://www.googleapis.com"
    token = session["token"]
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    folder_type = "application/vnd.google-apps.folder"
    query = urlencode({"spaces": "drive", "pageSize": 100, "fields": "nextPageToken,incompleteSearch,files(id)",
                       "q": f"trashed = false and mimeType = '{folder_type}' and "
                            f"appProperties has {{ key='cryptofileVault' and value='{vault}' }}"})
    page = vault_request(session, FILES + "?" + query, "GET", b"", None)
    folders = [item["id"] for item in page["files"]]
    if "nextPageToken" in page or len(set(folders)) != len(folders):
        raise ValueError()
    if folders:
        parent = min(folders)
    else:
        folder = json.dumps({"name": "Cryptofile", "mimeType": folder_type,
                             "appProperties": {"cryptofileVault": vault}}).encode()
        result = json.loads(drive_bytes(Request(base + FILES + "?fields=id", data=folder, headers=headers), 65536))
        parent = result["id"]
        if "error" in result or not VAULT_ID.fullmatch(parent):
            raise ValueError()

    # Keep immutable creates separate from deletable pairing replies.
    generated = drive_get(base + FILES + "/generateIds?count=1", token, 65536)
    ids = generated["ids"]
    if "error" in generated or not isinstance(ids, list) or len(ids) != 1 or not VAULT_ID.fullmatch(ids[0]):
        raise ValueError()
    if ids[0] in media or ids[0] in session["vault_owned"] or ids[0] in session["vault_pending"]:
        raise ValueError()
    metadata = json.dumps({"id": ids[0], "name": name, "parents": [parent]}).encode()
    boundary = "cf-" + secrets.token_hex(16)
    marker = b"--" + boundary.encode()
    if marker in body:
        raise ValueError()
    data = (marker + b"\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + metadata + b"\r\n" +
            marker + b"\r\nContent-Type: application/octet-stream\r\n\r\n" + body + b"\r\n" + marker + b"--\r\n")
    headers["Content-Type"] = "multipart/related; boundary=" + boundary
    url = base + "/upload" + FILES + "?uploadType=multipart&fields=id"
    result = json.loads(drive_bytes(Request(url, data=data, headers=headers), 65536))
    if "error" in result or result["id"] != ids[0]:
        raise ValueError()
    media[ids[0]] = limit
    return {"id": ids[0]}


def checkpoint_path():
    directory = os.environ.get("CRYPTOFILE_BROWSER_CHECKPOINTS")
    if not directory or not hasattr(os, "getuid"):
        return None
    try:
        directory = Path(directory).resolve(strict=True)
        info = directory.stat()
        if (directory.is_relative_to(Path(__file__).resolve().parents[1])
                or directory.is_relative_to(WEB.resolve()) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
            return None
        path = directory / "checkpoints.sqlite3"
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077):
            return path
    except (OSError, RuntimeError, ValueError):
        return None


def checkpoint(path, body):
    def unique_fields(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError
        return result

    data = json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or data.get("action") not in ("pair", "check", "prepare", "finish", "remote", "synced", "pull"):
        raise ValueError
    action = data["action"]
    fields = {"vault": 32, "header": 64, "head": 64}
    if action in ("prepare", "pull", "synced"):
        fields["next"] = 64
    if data.keys() != fields.keys() | {"action"}:
        raise ValueError
    for name, size in fields.items():
        value = data[name]
        pattern = "[0-9a-f]+" if name == "vault" else "[0-9A-Fa-f]+"
        if not isinstance(value, str) or len(value) != size or not re.fullmatch(pattern, value):
            raise ValueError
        data[name] = value.lower()
    vault, header, head = data["vault"], data["header"], data["head"]
    # Create privately even when the process umask permits group reads.
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS checkpoints (vault TEXT PRIMARY KEY, "
                   "header TEXT NOT NULL, head TEXT NOT NULL, pending TEXT, remote TEXT, "
                   "pull INTEGER NOT NULL DEFAULT 0)")
        # An older local head may already include unpublished edits.
        columns = {column[1] for column in db.execute("PRAGMA table_info(checkpoints)")}
        if "remote" not in columns:
            db.execute("ALTER TABLE checkpoints ADD COLUMN remote TEXT")
        if "pull" not in columns:
            db.execute("ALTER TABLE checkpoints ADD COLUMN pull INTEGER NOT NULL DEFAULT 0")
        row = db.execute("SELECT header, head, pending, remote, pull FROM checkpoints WHERE vault=?", (vault,)).fetchone()
        if row is None:
            if action != "pair":
                return False
            db.execute("INSERT INTO checkpoints (vault, header, head, remote) VALUES (?, ?, ?, ?)", (vault, header, head, head))
            return True
        stored_header, local, pending, remote, pulling = row
        if stored_header != header:
            return False
        if action == "finish" and pending == head:
            db.execute("UPDATE checkpoints SET head=?, pending=NULL, remote=?, pull=0 WHERE vault=?",
                       (head, head if pulling else remote, vault))
            return True
        if local != head or pending is not None:
            return False
        if action in ("remote", "synced", "pull"):
            if not isinstance(remote, str) or not re.fullmatch(r"[a-f0-9]{64}", remote):
                return False
            if action == "remote":
                return remote
            if action == "synced":
                if data["next"] != remote:
                    return False
                db.execute("UPDATE checkpoints SET remote=? WHERE vault=?", (head, vault))
                return True
        if action in ("prepare", "pull"):
            if data["next"] == head:
                return False
            db.execute("UPDATE checkpoints SET pending=?, pull=? WHERE vault=?", (data["next"], action == "pull", vault))
        return True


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
        self.respond(status, json.dumps(data).encode(), "application/json", cookie)

    def respond(self, status, body, mime, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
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
        upload = OBJECT_PATH.fullmatch(self.path)
        header = HEADER_PATH.fullmatch(self.path)
        try:
            length = int(self.headers["Content-Length"])
            limit = 0 if path == "/drive/list" else 256 if path == "/drive/download" else MAX_BACKUP
            if path == "/vault/checkpoint" or path.startswith(VAULT_PREFIX + "/"):
                limit = OBJECT_LIMIT if upload else HEADER_LIMIT if header else 4096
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
            if path == "/vault/checkpoint":
                store = checkpoint_path()
                if store is None:
                    return self.send_error(404)
                if (self.headers.get_content_type() != "application/json" or len(body) != length
                        or len(self.headers.get_all("Content-Type", [])) != 1):
                    return self.send_error(400)
                try:
                    ok = checkpoint(store, body)
                except (ValueError, RecursionError):
                    return self.send_error(400)
                except (OSError, sqlite3.Error):
                    return self.send_error(503)
                if isinstance(ok, str):
                    return self.json_response(200, {"ok": True, "remote": ok})
                return self.json_response(200 if ok else 409, {"ok": ok})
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
            if path in ("/drive/list", "/drive/download") or path.startswith(VAULT_PREFIX + "/"):
                if session.get("expires", 0) <= time.time() or not session.get("token"):
                    session.clear()
                    return self.json_response(401, {"error": "Drive session expired"})
                try:
                    if path.startswith(VAULT_PREFIX + "/"):
                        methods = self.headers.get_all("X-Vault-Method", [])
                        accounts = self.headers.get_all("X-Vault-Account", [])
                        if (accounts or upload or header) and accounts != [session.get("vault_account")]:
                            return self.send_error(400)
                        if upload or header:
                            if (methods != ["POST"]
                                    or self.headers.get_all("Content-Type") != ["application/octet-stream"]
                                    or len(body) != length or not body):
                                return self.send_error(400)
                            if header:
                                vault, digest = header.groups()
                                name = f"cf-header-v1-{vault}-{digest}"
                            else:
                                if length < 54 or not body.startswith(b"vault-chunk-v1"):
                                    return self.send_error(400)
                                vault, name = upload.groups()
                            return self.json_response(200, upload_object(session, vault, name, body, limit))
                        if len(methods) != 1:
                            return self.send_error(400)
                        result = vault_request(session, self.path[len(VAULT_PREFIX):], methods[0], body,
                                               self.headers.get("Content-Type"))
                        if result is None:
                            return self.send_error(400)
                        if isinstance(result, bytes):
                            return self.respond(204 if methods[0] == "DELETE" else 200, result, "application/octet-stream")
                        return self.json_response(200, result)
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
                        raise ValueError()  # noqa: TRY004 - Invalid JSON structure is a value error.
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
                        raise ValueError()  # noqa: TRY004 - Invalid JSON structure is a value error.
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
                return self.json_response(200, {"configured": bool(credentials()), "connected": bool(session.get("token")),
                                                "writerEnabled": checkpoint_path() is not None}, key)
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
        wasm = " 'wasm-unsafe-eval'" if path == "/preview/index.html" else ""
        self.send_header("Content-Security-Policy", f"default-src 'none'; script-src 'self'{wasm}; "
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
