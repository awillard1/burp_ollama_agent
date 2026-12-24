"""Captured request edits preserve routing and authentication boundaries."""

import json
import unittest

from burp_adapter import HistoryRecord
from request_bindings import replace_header, replace_json_path, replace_path_segment


class RequestBindingTests(unittest.TestCase):
    def test_path_header_and_json_edits(self):
        body = json.dumps({"item": "zero"})
        record = HistoryRecord("1", "https://lab.example/api/old-id",
            "POST /api/old-id HTTP/1.1\r\nHost: lab.example\r\n"
            "Cookie: sid=abc\r\nX-Trace: zero\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n{body}")
        updated = replace_path_segment(record, "old-id", "new_id")
        updated = replace_header(updated, "X-Trace", "trace-2")
        updated = replace_json_path(updated, "item", "two")
        self.assertEqual(updated.url, "https://lab.example/api/new_id")
        self.assertIn("POST /api/new_id HTTP/1.1", updated.raw_request)
        self.assertIn("Cookie: sid=abc", updated.raw_request)
        self.assertIn("X-Trace: trace-2", updated.raw_request)
        raw_body = updated.raw_request.partition("\r\n\r\n")[2]
        self.assertEqual(json.loads(raw_body)["item"], "two")
        self.assertIn(f"Content-Length: {len(raw_body.encode())}", updated.raw_request)

    def test_rejects_credential_and_routing_edits(self):
        record = HistoryRecord("1", "https://lab.example/api/old-id",
            "GET /api/old-id HTTP/1.1\r\nHost: lab.example\r\n"
            "Cookie: sid=abc\r\n\r\n")
        with self.assertRaisesRegex(ValueError, "authentication header"):
            replace_header(record, "Cookie", "sid=other")
        with self.assertRaisesRegex(ValueError, "identifier"):
            replace_path_segment(record, "old-id", "../admin")
        with self.assertRaisesRegex(ValueError, "control characters"):
            replace_header(record, "Cookie", "x\r\nHost: evil.example")
