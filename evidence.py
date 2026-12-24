"""Private, reviewable evidence packages for selected Burp history replays."""

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from workflow import redact_data


class EvidenceStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt" and self.root.stat().st_mode & 0o077:
            raise ValueError("Evidence directory must be owner-only (chmod 700)")

    def save_replay(self, record, response, profile, warnings, control=None,
                    effective_request=None):
        parsed = urlsplit(record.url)
        package = {
            "version": 1,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "history_id": record.history_id,
            "target": {"scheme": parsed.scheme, "host": parsed.hostname,
                       "port": parsed.port, "path": parsed.path},
            "method": record.raw_request.split(None, 1)[0],
            "request_excerpt": redact_data(record.raw_request[:4000]),
            "response": {"status": response["status"],
                         "body_excerpt": redact_data(response["body"][:4000]),
                         "body_sha256": hashlib.sha256(response["body"].encode()).hexdigest()},
            "control": ({"status": control["status"],
                         "body_excerpt": redact_data(control["body"][:2000])}
                        if control else None),
            "identity_marker": profile.expected_marker,
            "authentication": "verified" if not warnings else "unverified",
            "warnings": warnings,
            "effective_request_excerpt": redact_data(effective_request[:4000])
            if effective_request else None,
            "review_status": "operator_review_required",
        }
        identifier = uuid.uuid4().hex
        path = self.root / (identifier + ".json")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(package, output, indent=2, ensure_ascii=False)
            output.write("\n")
        return path

    def save_finding(self, finding_class, status, evidence_ids, control_ids,
                     results):
        def reference(result_id):
            parsed = json.loads(results.read(result_id, 0, 4000))
            return {"result_id": result_id, "sha256": results.digest(result_id),
                    "excerpt": redact_data(parsed["text"])}

        package = {
            "version": 1,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "kind": "finding_candidate",
            "finding_class": finding_class,
            "status": status,
            "evidence": [reference(item) for item in evidence_ids],
            "controls": [reference(item) for item in control_ids],
            "review_status": "operator_review_required",
        }
        path = self.root / (uuid.uuid4().hex + ".json")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(package, output, indent=2, ensure_ascii=False)
            output.write("\n")
        return path
