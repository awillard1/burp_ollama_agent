"""Private coverage, candidate, callback, and quality records."""

import hashlib
import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from agent_core import normalized_origin


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def route_shape(path):
    parts = []
    for part in path.split("/"):
        if re.fullmatch(r"\d+", part) or re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", part):
            parts.append("{id}")
        else:
            parts.append(part)
    return "/".join(parts) or "/"


def js_routes(javascript):
    return set(re.findall(r"['\"](/(?:api/)?[A-Za-z0-9_./{}-]{2,})['\"]", javascript))


def _body_parameters(raw):
    _, _, body = raw.partition("\r\n\r\n")
    if not body:
        _, _, body = raw.partition("\n\n")
    if not body:
        return set()
    try:
        parsed = json.loads(body)
        return set(parsed) if isinstance(parsed, dict) else set()
    except ValueError:
        return {key for key, _ in parse_qsl(body, keep_blank_values=True)}


def surface_from_record(record, role="unknown"):
    parsed = urlsplit(record.url)
    method = record.raw_request.split(None, 1)[0].upper()
    names = {key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}
    names |= _body_parameters(record.raw_request)
    return {
        "origin": normalized_origin(record.url),
        "path": route_shape(parsed.path or "/"),
        "method": method,
        "parameters": sorted(names),
        "role": role,
        "source": "burp_history",
    }


class DiscoveryStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not self.path.exists():
            self.path.touch(mode=0o600)
        if os.name != "nt" and self.path.stat().st_mode & 0o077:
            raise ValueError("Discovery database must be owner-only (chmod 600)")
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS surfaces (
                    key TEXT PRIMARY KEY, origin TEXT NOT NULL, path TEXT NOT NULL,
                    method TEXT NOT NULL, parameter TEXT NOT NULL, role TEXT NOT NULL,
                    source TEXT NOT NULL, seen_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS checks (
                    id INTEGER PRIMARY KEY, surface_key TEXT NOT NULL,
                    check_class TEXT NOT NULL, outcome TEXT NOT NULL,
                    request_count INTEGER NOT NULL, evidence_file TEXT,
                    created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS candidates (
                    id INTEGER PRIMARY KEY, surface_key TEXT NOT NULL,
                    candidate_class TEXT NOT NULL, evidence_file TEXT,
                    review_label TEXT NOT NULL DEFAULT 'unreviewed',
                    created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS callbacks (
                    token TEXT PRIMARY KEY, surface_key TEXT NOT NULL,
                    created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                    observed_at TEXT, event_sha256 TEXT);
            """)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path)
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def surface_key(origin, path, method, parameter, role):
        return hashlib.sha256(json.dumps([origin, path, method, parameter, role],
                                         sort_keys=True).encode()).hexdigest()

    def add_surface(self, surface):
        origin = "%s://%s:%s" % tuple(surface["origin"])
        keys = []
        for parameter in surface["parameters"] or [""]:
            key = self.surface_key(origin, surface["path"], surface["method"],
                                   parameter, surface["role"])
            with self._connect() as db:
                db.execute("""INSERT INTO surfaces
                    (key, origin, path, method, parameter, role, source, seen_at)
                    VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(key) DO UPDATE SET seen_at=excluded.seen_at""",
                    (key, origin, surface["path"], surface["method"], parameter,
                     surface["role"], surface["source"], utc_now()))
            keys.append(key)
        return keys

    def add_history(self, records, role="unknown"):
        return [key for record in records
                for key in self.add_surface(surface_from_record(record, role))]

    def add_openapi(self, spec, origin, role="unknown"):
        normalized = normalized_origin(origin)
        keys = []
        for path, operations in spec.get("paths", {}).items():
            shared = operations.get("parameters", [])
            for method, operation in operations.items():
                if method.lower() not in {"get", "post", "put", "patch", "delete", "head"}:
                    continue
                parameters = [item.get("name", "") for item in
                              shared + operation.get("parameters", []) if isinstance(item, dict)]
                body_schema = (operation.get("requestBody", {}).get("content", {})
                               .get("application/json", {}).get("schema", {}))
                parameters.extend(body_schema.get("properties", {}).keys())
                parameters = sorted({name for name in parameters if name})
                keys.extend(self.add_surface({
                    "origin": normalized, "path": route_shape(path),
                    "method": method.upper(), "parameters": parameters,
                    "role": role, "source": "openapi",
                }))
        return keys

    def add_js_routes(self, javascript, origin, role="unknown", allowed_routes=None):
        normalized = normalized_origin(origin)
        routes = js_routes(javascript)
        if allowed_routes is not None:
            routes &= set(allowed_routes)
        return [key for route in sorted(routes)
                for key in self.add_surface({
                    "origin": normalized, "path": route_shape(route),
                    "method": "GET", "parameters": [], "role": role,
                    "source": "javascript",
                })]

    def record_check(self, surface_key, check_class, outcome, request_count,
                     evidence_file=None):
        if outcome not in {"no_signal", "signal_only", "candidate",
                           "pending_callback", "blocked", "assertion_failed"}:
            raise ValueError("Unsupported check outcome")
        with self._connect() as db:
            db.execute("""INSERT INTO checks
                (surface_key, check_class, outcome, request_count, evidence_file, created_at)
                VALUES (?,?,?,?,?,?)""", (surface_key, check_class, outcome,
                                            request_count, str(evidence_file) if evidence_file else None,
                                            utc_now()))

    def add_candidate(self, surface_key, candidate_class, evidence_file=None):
        with self._connect() as db:
            cursor = db.execute("""INSERT INTO candidates
                (surface_key, candidate_class, evidence_file, created_at)
                VALUES (?,?,?,?)""", (surface_key, candidate_class,
                                       str(evidence_file) if evidence_file else None, utc_now()))
            return cursor.lastrowid

    def review(self, candidate_id, label):
        if label not in {"confirmed", "rejected", "inconclusive"}:
            raise ValueError("Invalid review label")
        with self._connect() as db:
            cursor = db.execute("UPDATE candidates SET review_label=? WHERE id=?",
                                (label, candidate_id))
            if cursor.rowcount != 1:
                raise ValueError("Candidate not found")

    def candidates(self, limit=100):
        if not 1 <= limit <= 200:
            raise ValueError("Candidate limit must be between 1 and 200")
        with self._connect() as db:
            rows = db.execute("""SELECT c.id, c.candidate_class, c.review_label,
                c.evidence_file, c.created_at, s.origin, s.path, s.method,
                s.parameter, s.role FROM candidates c
                LEFT JOIN surfaces s ON s.key=c.surface_key
                ORDER BY c.id DESC LIMIT ?""", (limit,)).fetchall()
        return [{"id": i, "class": kind, "review": label, "evidence_file": evidence,
                 "created_at": created, "origin": origin, "path": path,
                 "method": method, "parameter": parameter, "role": role}
                for i, kind, label, evidence, created, origin, path, method,
                parameter, role in rows]

    def candidate(self, candidate_id):
        with self._connect() as db:
            row = db.execute("""SELECT id, candidate_class, review_label, evidence_file,
                created_at FROM candidates WHERE id=?""", (candidate_id,)).fetchone()
        return {"id": row[0], "class": row[1], "review": row[2],
                "evidence_file": row[3], "created_at": row[4]} if row else None

    def checks(self, limit=100):
        if not 1 <= limit <= 200:
            raise ValueError("Check limit must be between 1 and 200")
        with self._connect() as db:
            rows = db.execute("""SELECT c.id, c.check_class, c.outcome,
                c.request_count, c.created_at, s.path, s.method, s.parameter,
                s.role FROM checks c LEFT JOIN surfaces s ON s.key=c.surface_key
                ORDER BY c.id DESC LIMIT ?""", (limit,)).fetchall()
        return [{"id": i, "class": kind, "outcome": outcome, "requests": requests,
                 "created_at": created, "path": path, "method": method,
                 "parameter": parameter, "role": role}
                for i, kind, outcome, requests, created, path, method,
                parameter, role in rows]

    def register_callback(self, surface_key, ttl_hours=24):
        token = secrets.token_urlsafe(18)
        expires = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
        with self._connect() as db:
            db.execute("""INSERT INTO callbacks
                (token, surface_key, created_at, expires_at) VALUES (?,?,?,?)""",
                (token, surface_key, utc_now(), expires))
        return token

    def observe_callback(self, token, event):
        now = datetime.now(timezone.utc)
        digest = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
        with self._connect() as db:
            row = db.execute("SELECT expires_at, surface_key, observed_at FROM callbacks WHERE token=?", (token,)).fetchone()
            if not row or datetime.fromisoformat(row[0]) < now:
                return False
            db.execute("UPDATE callbacks SET observed_at=?, event_sha256=? WHERE token=?",
                       (now.isoformat(), digest, token))
            if row[2] is None:
                db.execute("""INSERT INTO candidates
                    (surface_key, candidate_class, created_at) VALUES (?,?,?)""",
                    (row[1], "callback_observed", now.isoformat()))
        return True

    def callback_status(self, token):
        with self._connect() as db:
            row = db.execute("""SELECT surface_key, expires_at, observed_at
                FROM callbacks WHERE token=?""", (token,)).fetchone()
        return {"surface_key": row[0], "expires_at": row[1],
                "observed": bool(row[2])} if row else None

    def report(self):
        with self._connect() as db:
            surfaces = db.execute("SELECT COUNT(*) FROM surfaces").fetchone()[0]
            checked = db.execute("SELECT COUNT(DISTINCT surface_key) FROM checks").fetchone()[0]
            checks = db.execute("SELECT COUNT(*), COALESCE(SUM(request_count),0) FROM checks").fetchone()
            labels = dict(db.execute("SELECT review_label, COUNT(*) FROM candidates GROUP BY review_label"))
            callbacks = dict(db.execute("""SELECT CASE WHEN observed_at IS NULL THEN 'pending'
                ELSE 'observed' END, COUNT(*) FROM callbacks GROUP BY 1"""))
            gaps = db.execute("""SELECT path, method, parameter, role FROM surfaces
                WHERE key NOT IN (SELECT surface_key FROM checks) ORDER BY seen_at DESC LIMIT 30""").fetchall()
            recent = db.execute("""SELECT c.id, c.candidate_class, c.review_label,
                s.path, s.method, s.parameter, s.role FROM candidates c
                LEFT JOIN surfaces s ON s.key=c.surface_key
                ORDER BY c.id DESC LIMIT 30""").fetchall()
        confirmed = labels.get("confirmed", 0)
        return {
            "surfaces": surfaces, "tested_surfaces": checked,
            "coverage_fraction": round(checked / surfaces, 3) if surfaces else 0,
            "checks": checks[0], "target_requests": checks[1],
            "candidates": labels,
            "false_positive_fraction": round(labels.get("rejected", 0) /
                                             max(1, confirmed + labels.get("rejected", 0)), 3),
            "requests_per_confirmed": round(checks[1] / confirmed, 2) if confirmed else None,
            "callbacks": callbacks,
            "recent_candidates": [
                {"id": i, "class": kind, "review": label, "path": path,
                 "method": method, "parameter": parameter, "role": role}
                for i, kind, label, path, method, parameter, role in recent],
            "untested": [{"path": p, "method": m, "parameter": a, "role": r}
                         for p, m, a, r in gaps],
        }
