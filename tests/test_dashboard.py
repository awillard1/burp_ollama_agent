"""Exercise the local dashboard API without a browser or Burp."""

import http.client
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from dashboard import make_handler
from discovery_store import DiscoveryStore


class DashboardTests(unittest.TestCase):
    def test_auth_review_and_evidence_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence_root = root / "evidence"
            evidence_root.mkdir()
            evidence = evidence_root / "sample.json"
            evidence.write_text(json.dumps({"response": {"status": 200,
                "body_excerpt": "review marker"}}), encoding="utf-8")
            store = DiscoveryStore(root / "discovery.sqlite3")
            key = store.add_surface({"origin": ("https", "lab.example", 443),
                "path": "/private", "method": "GET", "parameters": [],
                "role": "viewer", "source": "burp_history"})[0]
            candidate_id = store.add_candidate(key, "cross_role_protected_marker", evidence)
            escaped_id = store.add_candidate(key, "external_evidence", root / "outside.json")
            (root / "outside.json").write_text('{"secret":"outside"}', encoding="utf-8")
            server = ThreadingHTTPServer(("127.0.0.1", 0),
                make_handler(store, evidence_root, "test-token"))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def request(method, path, body=None, token=None, host=None):
                    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    headers = {"Host": host or f"127.0.0.1:{server.server_port}"}
                    if token:
                        headers["Authorization"] = "Bearer " + token
                    if body is not None:
                        headers["Content-Type"] = "application/json"
                    connection.request(method, path, body, headers)
                    response = connection.getresponse()
                    result = response.status, response.read().decode()
                    connection.close()
                    return result

                self.assertEqual(request("GET", "/api/report")[0], 401)
                self.assertEqual(request("GET", "/api/report", token="test-token",
                                         host="evil.example")[0], 403)
                status, body = request("GET", "/api/candidates", token="test-token")
                self.assertEqual(status, 200)
                self.assertNotIn("evidence_file", body)
                self.assertIn(candidate_id, [item["id"] for item in json.loads(body)])
                status, body = request("GET", f"/api/candidates/{candidate_id}/evidence",
                                       token="test-token")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["response"]["status"], 200)
                self.assertEqual(request("GET", f"/api/candidates/{escaped_id}/evidence",
                                         token="test-token")[0], 404)
                self.assertEqual(request("POST", f"/api/candidates/{candidate_id}/review",
                    json.dumps({"label": "confirmed"}), token="wrong")[0], 401)
                self.assertEqual(request("POST", f"/api/candidates/{candidate_id}/review",
                    json.dumps({"label": "invalid"}), token="test-token")[0], 400)
                self.assertEqual(request("POST", f"/api/candidates/{candidate_id}/review",
                    json.dumps({"label": "confirmed"}), token="test-token")[0], 200)
                self.assertEqual(store.candidate(candidate_id)["review"], "confirmed")
                self.assertEqual(request("GET", "/", token=None)[0], 200)
                self.assertEqual(request("GET", "/app.js", token=None)[0], 200)
                self.assertEqual(request("GET", "/style.css", token=None)[0], 200)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
