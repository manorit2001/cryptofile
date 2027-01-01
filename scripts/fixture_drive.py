"""Loopback Drive for synthetic native journeys. Upload only encrypted test data."""

import argparse
import base64
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import parse_qsl, urlsplit

FILES = "/drive/v3/files"
UPLOAD = "/upload" + FILES
MAX_STATE = 64 << 20
MAX_UPLOAD = 16 << 20
MAX_FILES = 4096
ID = re.compile(r"[1-9][0-9]{0,11}")
NAME = re.compile(r"(?:cf-header-v1-[a-f0-9]{32}-|cf-head-v1-[a-f0-9]{64}-)?[a-f0-9]{64}"
                  r"|cf-pair-v1-(?:offer|[a-f0-9]{64})")
state = None
next_id = 1
files = {}
sessions = {}


def require(valid):
    if not valid:
        raise ValueError("invalid fixture data")


def validate(meta, size):
    require(isinstance(meta, dict) and ID.fullmatch(meta["id"]) and int(meta["id"]) < next_id)
    require(0 <= size <= MAX_UPLOAD)
    if meta["name"] == "Cryptofile":
        require(size == 0 and set(meta) == {"name", "id", "mimeType", "appProperties"})
        require(meta["mimeType"] == "application/vnd.google-apps.folder")
        props = meta["appProperties"]
        require(isinstance(props, dict) and set(props) == {"cryptofileVault"})
        require(re.fullmatch(r"[a-f0-9]{32}", props["cryptofileVault"]))
    else:
        require(NAME.fullmatch(meta["name"]) and set(meta) <= {"id", "name", "parents"})
        parents = meta.get("parents", [])
        require(isinstance(parents, list) and len(parents) <= 1 and all(map(ID.fullmatch, parents)))


def load(directory):
    global state, next_id
    require(not directory.is_symlink())
    directory.mkdir(parents=True, exist_ok=True)
    state = directory / "state.json"
    require(all(entry == state for entry in directory.iterdir()))
    require(not state.is_symlink())
    if not state.exists():
        return
    require(state.is_file() and state.stat().st_size <= MAX_STATE)
    saved = json.loads(state.read_bytes())
    require(isinstance(saved, dict) and set(saved) == {"nextId", "files"})
    next_id = saved["nextId"]
    require(type(next_id) is int and 1 <= next_id <= 10**12)
    require(isinstance(saved["files"], list) and len(saved["files"]) <= MAX_FILES)
    for entry in saved["files"]:
        require(isinstance(entry, list) and len(entry) == 2)
        meta, encoded = entry
        data = base64.b64decode(encoded, validate=True)
        validate(meta, len(data))
        require(meta["id"] not in files)
        files[meta["id"]] = meta, data


def save():
    if state is None:
        return
    require(len(files) <= MAX_FILES and next_id <= 10**12)
    entries = [[meta, base64.b64encode(data).decode()] for meta, data in files.values()]
    payload = json.dumps({"nextId": next_id, "files": entries}).encode()
    require(len(payload) <= MAX_STATE)
    path = None
    try:
        with NamedTemporaryFile(dir=state.parent, delete=False) as tmp:
            path = Path(tmp.name)
            tmp.write(payload)
        path.replace(state)
    finally:
        if path is not None:
            path.unlink(missing_ok=True)


def allocate():
    global next_id
    remote = str(next_id)
    next_id += 1
    return remote


def listing(params):
    query = params["q"]
    name = re.search(r"name = '([^']+)'", query)
    vault = re.search(r"value='([^']+)'", query)
    parents = re.findall(r"'([^']+)' in parents", query)
    matches = []
    for meta, _ in reversed(files.values()):
        if name and meta["name"] != name[1]:
            continue
        if "mimeType =" in query and meta.get("mimeType") != "application/vnd.google-apps.folder":
            continue
        if vault and meta.get("appProperties", {}).get("cryptofileVault") != vault[1]:
            continue
        if parents and set(parents).isdisjoint(meta.get("parents", ["root"])):
            continue
        matches.append(meta)
    start = int(params.get("pageToken", 0))
    end = start + int(params["pageSize"])
    page = {"files": matches[start:end]}
    if end < len(matches):
        page["nextPageToken"] = str(end)
    return page


class Drive(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, value, status=200, **headers):
        binary = isinstance(value, bytes)
        body = value if binary else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream" if binary else "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, val in headers.items():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def store(self, meta, data):
        remote = meta["id"]
        if remote in files:
            return self.reply({}, 409)
        if state is not None:
            validate(meta, len(data))
        files[remote] = meta, data
        try:
            save()
        except (ValueError, OSError):
            del files[remote]
            raise
        self.reply({"id": remote})

    def body(self):
        size = int(self.headers["Content-Length"])
        if state is not None:
            limit = MAX_UPLOAD + 65536 if self.path.startswith(UPLOAD) else 65536
            require(0 <= size <= limit)
        body = self.rfile.read(size)
        require(len(body) == size)
        return body

    def request_drive(self):
        if state is not None and self.command == "POST" and self.path == "/shutdown":
            self.server.stopping = True
            return self.reply({})
        try:
            self.drive()
        except (ValueError, KeyError, TypeError, RecursionError):
            self.reply({}, 400)
        except OSError:
            self.reply({}, 500)

    def drive(self):
        if self.headers.get("Authorization") != "Bearer fixture":
            return self.reply({}, 401)
        url = urlsplit(self.path)
        params = dict(parse_qsl(url.query))
        path = url.path
        if self.command == "GET":
            if path == "/drive/v3/about":
                return self.reply({"user": {"permissionId": "fixture-owner"}})
            if path == FILES + "/generateIds":
                remote = allocate()
                save()
                return self.reply({"ids": [remote]})
            if path == FILES:
                return self.reply(listing(params))
            remote = path.removeprefix(FILES + "/")
            if remote in files:
                meta, data = files[remote]
                return self.reply(data if params.get("alt") == "media" else meta)
        elif self.command == "POST":
            body = self.body()
            if path == FILES:
                return self.store(dict(json.loads(body), id=allocate()), b"")
            if path == UPLOAD and params.get("uploadType") == "multipart":
                boundary = self.headers.get_boundary()
                require(boundary)
                boundary = b"--" + boundary.encode()
                _, metadata, media, _ = body.split(boundary)
                meta = json.loads(metadata.split(b"\r\n\r\n", 1)[1])
                return self.store(meta, media.split(b"\r\n\r\n", 1)[1].removesuffix(b"\r\n"))
            if path == UPLOAD and params.get("uploadType") == "resumable":
                meta = json.loads(body)
                remote = meta["id"]
                size = int(self.headers["X-Upload-Content-Length"])
                if state is not None:
                    validate(meta, size)
                    require(remote in sessions or len(sessions) < MAX_FILES)
                sessions[remote] = meta, size
                location = f"http://127.0.0.1:{self.server.server_port}{UPLOAD}?upload_id={remote}"
                return self.reply({}, Location=location)
        elif self.command == "PUT" and path == UPLOAD:
            remote = params["upload_id"]
            if remote in sessions:
                meta, size = sessions[remote]
                if self.headers["Content-Range"] == f"bytes */{size}":
                    return self.reply({}, 308)
                data = self.body()
                if len(data) != size or self.headers["Content-Range"] != f"bytes 0-{size-1}/{size}":
                    return self.reply({}, 400)
                del sessions[remote]
                return self.store(meta, data)
        self.reply({}, 404)

    do_GET = do_POST = do_PUT = request_drive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exchange", type=Path)
    args = parser.parse_args()
    if args.exchange is not None:
        try:
            load(args.exchange)
        except (ValueError, KeyError, TypeError, RecursionError, OSError):
            parser.error("invalid Drive exchange directory or state")
    with HTTPServer(("127.0.0.1", 0), Drive) as server:
        print(server.server_port, flush=True)
        server.stopping = False
        while not server.stopping:
            server.handle_request()
