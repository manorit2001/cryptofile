"""Single-account, in-memory Drive for native integration journeys."""

import itertools
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

FILES = "/drive/v3/files"
UPLOAD = "/upload" + FILES
ids = itertools.count(1)
files = {}
sessions = {}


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
        files[remote] = meta, data
        self.reply({"id": remote})

    def request_drive(self):
        if self.headers.get("Authorization") != "Bearer fixture":
            return self.reply({}, 401)
        url = urlsplit(self.path)
        params = dict(parse_qsl(url.query))
        path = url.path
        if self.command == "GET":
            if path == "/drive/v3/about":
                return self.reply({"user": {"permissionId": "fixture-owner"}})
            if path == FILES + "/generateIds":
                return self.reply({"ids": [str(next(ids))]})
            if path == FILES:
                return self.reply(listing(params))
            remote = path.removeprefix(FILES + "/")
            if remote in files:
                meta, data = files[remote]
                return self.reply(data if params.get("alt") == "media" else meta)
        elif self.command == "POST":
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if path == FILES:
                return self.store(dict(json.loads(body), id=str(next(ids))), b"")
            if path == UPLOAD and params.get("uploadType") == "multipart":
                boundary = b"--" + self.headers.get_boundary().encode()
                _, metadata, media, _ = body.split(boundary)
                meta = json.loads(metadata.split(b"\r\n\r\n", 1)[1])
                return self.store(meta, media.split(b"\r\n\r\n", 1)[1].removesuffix(b"\r\n"))
            if path == UPLOAD and params.get("uploadType") == "resumable":
                meta = json.loads(body)
                remote = meta["id"]
                sessions[remote] = meta, int(self.headers["X-Upload-Content-Length"])
                location = f"http://127.0.0.1:{self.server.server_port}{UPLOAD}?upload_id={remote}"
                return self.reply({}, Location=location)
        elif self.command == "PUT" and path == UPLOAD:
            remote = params["upload_id"]
            if remote in sessions:
                meta, size = sessions[remote]
                if self.headers["Content-Range"] == f"bytes */{size}":
                    return self.reply({}, 308)
                data = self.rfile.read(int(self.headers["Content-Length"]))
                if len(data) != size or self.headers["Content-Range"] != f"bytes 0-{size-1}/{size}":
                    return self.reply({}, 400)
                del sessions[remote]
                return self.store(meta, data)
        self.reply({}, 404)

    do_GET = do_POST = do_PUT = request_drive


if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 0), Drive) as server:
        print(server.server_port, flush=True)
        server.serve_forever()
