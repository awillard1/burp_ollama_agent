#!/usr/bin/env python3
"""Loopback-only review dashboard for private discovery evidence."""

import argparse
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from discovery_store import DiscoveryStore


ASSETS = Path(__file__).with_name("dashboard_assets")


def make_handler(store, evidence_root, token):
    root = Path(evidence_root).resolve()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, body, content_type="application/json; charset=utf-8"):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def _local(self):
            host = self.headers.get("Host", "")
            return self.client_address[0] == "127.0.0.1" and host in {
                f"127.0.0.1:{self.server.server_port}",
                f"localhost:{self.server.server_port}"}

        def _authorized(self):
            return secrets.compare_digest(self.headers.get("Authorization", ""),
                                          "Bearer " + token)

        def _candidate_id(self, path, suffix=""):
            prefix = "/api/candidates/"
            if not path.startswith(prefix) or not path.endswith(suffix):
                return None
            value = path[len(prefix):len(path)-len(suffix) if suffix else None]
            return int(value) if value.isdecimal() and 0 < int(value) < 2**31 else None

        def do_GET(self):
            if not self._local():
                self._send(403, '{"error":"Local access only"}')
                return
            path = urlsplit(self.path).path
            if path in ("/", "/app.js", "/style.css"):
                filename, content_type = {
                    "/": ("index.html", "text/html; charset=utf-8"),
                    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                    "/style.css": ("style.css", "text/css; charset=utf-8")}[path]
                self._send(200, (ASSETS / filename).read_text(encoding="utf-8"), content_type)
                return
            if not self._authorized():
                self._send(401, '{"error":"Dashboard token required"}')
                return
            if path == "/api/report":
                self._send(200, json.dumps(store.report()))
            elif path == "/api/checks":
                self._send(200, json.dumps(store.checks()))
            elif path == "/api/candidates":
                self._send(200, json.dumps([
                    {key: value for key, value in item.items() if key != "evidence_file"}
                    | {"has_evidence": bool(item["evidence_file"])}
                    for item in store.candidates()]))
            elif (candidate_id := self._candidate_id(path, "/evidence")) is not None:
                candidate = store.candidate(candidate_id)
                if not candidate or not candidate["evidence_file"]:
                    self._send(404, '{"error":"Evidence unavailable"}')
                    return
                evidence = Path(candidate["evidence_file"]).resolve()
                if not evidence.is_relative_to(root) or evidence.suffix != ".json":
                    self._send(404, '{"error":"Evidence unavailable"}')
                    return
                try:
                    if evidence.stat().st_size > 65536:
                        raise ValueError("Evidence too large")
                    package = json.loads(evidence.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    self._send(404, '{"error":"Evidence unavailable"}')
                    return
                self._send(200, json.dumps(package))
            else:
                self._send(404, '{"error":"Not found"}')

        def do_POST(self):
            if not self._local():
                self._send(403, '{"error":"Local access only"}')
                return
            if not self._authorized():
                self._send(401, '{"error":"Dashboard token required"}')
                return
            candidate_id = self._candidate_id(urlsplit(self.path).path, "/review")
            if candidate_id is None or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                self._send(404, '{"error":"Not found"}')
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 256:
                    raise ValueError("Invalid body size")
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"label"}:
                    raise ValueError("Expected review label")
                store.review(candidate_id, body["label"])
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                self._send(400, json.dumps({"error": str(exc)}))
                return
            self._send(200, json.dumps({"id": candidate_id, "review": body["label"]}))

        def log_message(self, _format, *_args):
            pass

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=".agent-data/discovery.sqlite3")
    parser.add_argument("--evidence-dir", default=".agent-data/evidence")
    parser.add_argument("--port", type=int, default=8770)
    args = parser.parse_args()
    token = secrets.token_urlsafe(24)
    store = DiscoveryStore(args.db)
    server = ThreadingHTTPServer(("127.0.0.1", args.port),
        make_handler(store, args.evidence_dir, token))
    print(f"Dashboard: http://127.0.0.1:{server.server_port}/#{token}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
