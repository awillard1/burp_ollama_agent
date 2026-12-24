#!/usr/bin/env python3
"""Optional HTTP callback collector for user-owned, authorized canaries."""

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from discovery_store import DiscoveryStore


def make_handler(store, ingest_token):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parts = urlsplit(self.path).path.split("/")
            if len(parts) != 3 or parts[1] != "c" or not parts[2]:
                self.send_error(404)
                return
            observed = store.observe_callback(parts[2], {
                "kind": "http_get", "path": "/c/<token>",
                "remote": self.client_address[0],
            })
            self.send_response(204 if observed else 404)
            self.end_headers()

        def do_POST(self):
            if urlsplit(self.path).path != "/events" or not ingest_token:
                self.send_error(404)
                return
            if self.headers.get("Authorization") != "Bearer " + ingest_token:
                self.send_error(401)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 4096:
                self.send_error(413)
                return
            try:
                event = json.loads(self.rfile.read(length))
                token = event["token"]
                if not isinstance(token, str):
                    raise ValueError("token must be text")
            except (ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            observed = store.observe_callback(token, event)
            self.send_response(204 if observed else 404)
            self.end_headers()

        def log_message(self, _format, *_args):
            # Do not log callback tokens or request metadata.
            pass

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=".agent-data/discovery.sqlite3")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8769)
    args = parser.parse_args()
    store = DiscoveryStore(args.db)
    ingest_token = os.environ.get("BURP_CALLBACK_INGEST_TOKEN", "")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(store, ingest_token))
    print("Callback collector listening on %s:%s" % (args.host, args.port))
    server.serve_forever()


if __name__ == "__main__":
    main()
