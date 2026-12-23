"""Local durable storage. No AWS clients, embedding models, or network access."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import uuid

from filelock import FileLock

BACKEND_DIR = Path(__file__).resolve().parent.parent


def data_directory() -> Path:
    return Path(os.getenv("ACA_DATA_DIR", str(BACKEND_DIR / "data"))).resolve()


def chroma_directory() -> Path:
    return Path(os.getenv("CHROMA_DB_PATH", str(BACKEND_DIR / "chroma_db"))).resolve()


class ExecutionStore:
    """Transactional history with the same dictionary payloads as the old log."""

    def __init__(self, data_dir: Path, legacy_log: Path):
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / "aca.sqlite3"
        self.legacy_log = Path(legacy_log)
        self._initialized = False
        self._init_lock = threading.Lock()

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            yield connection
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        with self._init_lock:
            if self._initialized:
                return
            self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with self._connection() as connection:
                os.chmod(self.path, 0o600)
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, 1, 2, 3, 4, 5, 6, 7, 8):
                    raise RuntimeError("Unsupported application database schema")
                if version in (1, 2, 3, 4, 5, 6, 7):
                    backups = self.data_dir / "backups"
                    backups.mkdir(exist_ok=True, mode=0o700)
                    backup = backups / f"schema-v{version}-{uuid.uuid4().hex}.sqlite3"
                    with closing(sqlite3.connect(backup)) as destination:
                        os.chmod(backup, 0o600)
                        connection.backup(destination)
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS executions "
                    "(execution_id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS metadata "
                    "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS sessions "
                    "(token_hash TEXT PRIMARY KEY, csrf_token TEXT NOT NULL, "
                    "operator TEXT NOT NULL, config_tag TEXT NOT NULL, expires REAL NOT NULL, "
                    "role TEXT NOT NULL DEFAULT 'admin', auth_source TEXT NOT NULL DEFAULT 'env')"
                )
                session_cols = {
                    row[1] for row in connection.execute("PRAGMA table_info(sessions)").fetchall()
                }
                if "role" not in session_cols:
                    connection.execute("ALTER TABLE sessions ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
                if "auth_source" not in session_cols:
                    connection.execute("ALTER TABLE sessions ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'env'")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS users ("
                    "username TEXT PRIMARY KEY, "
                    "role TEXT NOT NULL, "
                    "auth_source TEXT NOT NULL DEFAULT 'local', "
                    "password_hash TEXT NOT NULL DEFAULT '', "
                    "oidc_issuer TEXT NOT NULL DEFAULT '', "
                    "oidc_sub TEXT NOT NULL DEFAULT '', "
                    "email TEXT NOT NULL DEFAULT '', "
                    "display_name TEXT NOT NULL DEFAULT '', "
                    "credential_tag TEXT NOT NULL, "
                    "disabled INTEGER NOT NULL DEFAULT 0, "
                    "created_at TEXT NOT NULL, "
                    "updated_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_identity "
                    "ON users(oidc_issuer, oidc_sub) WHERE oidc_sub != ''"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS audit_events ("
                    "sequence INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "recorded_at TEXT NOT NULL, "
                    "actor TEXT NOT NULL, "
                    "actor_role TEXT NOT NULL, "
                    "actor_kind TEXT NOT NULL, "
                    "event_type TEXT NOT NULL, "
                    "resource TEXT NOT NULL DEFAULT '', "
                    "outcome TEXT NOT NULL, "
                    "detail TEXT NOT NULL DEFAULT '')"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS audit_events_actor ON audit_events(actor, recorded_at)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS audit_events_type ON audit_events(event_type, recorded_at)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS oidc_states ("
                    "state_hash TEXT PRIMARY KEY, "
                    "binding_hash TEXT NOT NULL, "
                    "nonce TEXT NOT NULL, "
                    "code_verifier TEXT NOT NULL, "
                    "redirect_after TEXT NOT NULL DEFAULT '/', "
                    "expires REAL NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS login_attempts "
                    "(source TEXT PRIMARY KEY, window_start REAL NOT NULL, attempts INTEGER NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS scans (scan_id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
                )
                connection.execute("CREATE TABLE IF NOT EXISTS action_requests (request_key TEXT PRIMARY KEY, request_hash TEXT NOT NULL, execution_id TEXT NOT NULL)")
                connection.execute("CREATE TABLE IF NOT EXISTS action_locks (lock_key TEXT PRIMARY KEY, execution_id TEXT NOT NULL)")
                connection.execute("CREATE TABLE IF NOT EXISTS action_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, execution_id TEXT NOT NULL, payload TEXT NOT NULL)")
                connection.execute("CREATE TABLE IF NOT EXISTS jobs (job_id TEXT PRIMARY KEY, status TEXT NOT NULL, owner TEXT, lease_until REAL, payload TEXT NOT NULL)")
                connection.execute("CREATE TABLE IF NOT EXISTS job_requests (request_key TEXT PRIMARY KEY, request_hash TEXT NOT NULL, job_id TEXT NOT NULL)")
                connection.execute("CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status, lease_until)")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS finding_states ("
                    "finding_id TEXT PRIMARY KEY, "
                    "account_id TEXT NOT NULL DEFAULT '', "
                    "region TEXT NOT NULL DEFAULT '', "
                    "rule TEXT NOT NULL DEFAULT '', "
                    "resource_id TEXT NOT NULL DEFAULT '', "
                    "state TEXT NOT NULL, "
                    "reason TEXT NOT NULL, "
                    "actor TEXT NOT NULL DEFAULT '', "
                    "created_at TEXT NOT NULL, "
                    "updated_at TEXT NOT NULL, "
                    "expires_at TEXT)"
                )
                connection.execute("CREATE INDEX IF NOT EXISTS finding_states_state ON finding_states(state, expires_at)")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS aws_accounts ("
                    "account_id TEXT PRIMARY KEY, "
                    "display_name TEXT NOT NULL, "
                    "read_role_arn TEXT NOT NULL, "
                    "write_role_arn TEXT NOT NULL DEFAULT '', "
                    "external_id TEXT NOT NULL, "
                    "default_region TEXT NOT NULL DEFAULT 'us-east-1', "
                    "partition TEXT NOT NULL DEFAULT 'aws', "
                    "enabled INTEGER NOT NULL DEFAULT 1, "
                    "created_at TEXT NOT NULL, "
                    "updated_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS scheduled_jobs ("
                    "schedule_id TEXT PRIMARY KEY, "
                    "name TEXT NOT NULL, "
                    "operation TEXT NOT NULL, "
                    "account_id TEXT NOT NULL DEFAULT '', "
                    "region TEXT NOT NULL DEFAULT 'us-east-1', "
                    "interval_minutes INTEGER NOT NULL, "
                    "enabled INTEGER NOT NULL DEFAULT 1, "
                    "notify_on_new_high INTEGER NOT NULL DEFAULT 1, "
                    "notify_on_budget_alert INTEGER NOT NULL DEFAULT 1, "
                    "cost_anomaly_pct REAL, "
                    "next_run_at REAL NOT NULL, "
                    "last_run_at REAL, "
                    "last_job_id TEXT, "
                    "last_status TEXT, "
                    "last_notified_at REAL, "
                    "last_high_finding_ids TEXT NOT NULL DEFAULT '[]', "
                    "created_by TEXT NOT NULL DEFAULT '', "
                    "created_at TEXT NOT NULL, "
                    "updated_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS scheduled_jobs_due ON scheduled_jobs(enabled, next_run_at)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS notification_deliveries ("
                    "delivery_id TEXT PRIMARY KEY, "
                    "schedule_id TEXT NOT NULL DEFAULT '', "
                    "job_id TEXT NOT NULL DEFAULT '', "
                    "account_id TEXT NOT NULL DEFAULT '', "
                    "region TEXT NOT NULL DEFAULT '', "
                    "event_type TEXT NOT NULL, "
                    "severity TEXT NOT NULL DEFAULT 'HIGH', "
                    "status TEXT NOT NULL, "
                    "http_status INTEGER, "
                    "summary TEXT NOT NULL DEFAULT '', "
                    "recorded_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS notification_deliveries_time ON notification_deliveries(recorded_at DESC)"
                )
                if version in (1, 2, 3, 4):
                    import time
                    for (payload,) in connection.execute('SELECT payload FROM executions').fetchall():
                        entry = json.loads(payload)
                        if entry.get('status') not in ('planning', 'applying', 'uncertain', 'failed') or entry.get('job_id'):
                            continue
                        job_id = 'job_' + uuid.uuid4().hex
                        mutation = entry['status'] != 'planning'
                        job = {'job_id': job_id, 'operation': '_legacy_action', 'status': 'reconciliation_required' if mutation else 'interrupted',
                               'stage': 'Legacy operation requires review', 'created_at': time.time(), 'updated_at': time.time(),
                               'execution_id': entry['execution_id'], 'aws_identity': entry.get('aws_identity'), 'events': [],
                               'error': 'Imported history is never automatically dispatched; inspect original worker and AWS state.'}
                        connection.execute('INSERT INTO jobs VALUES (?, ?, NULL, NULL, ?)', (job_id, job['status'], json.dumps(job)))
                        entry['job_id'] = job_id
                        if entry['status'] == 'applying':
                            entry['status'] = 'uncertain'
                        connection.execute('UPDATE executions SET payload=? WHERE execution_id=?', (json.dumps(entry), entry['execution_id']))
                connection.execute("PRAGMA user_version = 8")
                if not connection.execute(
                    "SELECT 1 FROM metadata WHERE key = 'legacy_history_imported'"
                ).fetchone():
                    self._import_history(connection)
                    connection.execute(
                        "INSERT INTO metadata VALUES ('legacy_history_imported', ?)",
                        (datetime.now(timezone.utc).isoformat(),),
                    )
                connection.commit()
            self._initialized = True

    def _import_history(self, connection):
        if not self.legacy_log.exists():
            return
        raw = self.legacy_log.read_bytes()
        backup_dir = self.data_dir / "backups"
        backup_dir.mkdir(exist_ok=True, mode=0o700)
        digest = hashlib.sha256(raw).hexdigest()
        backup = backup_dir / f"execution_log-{digest}.json"
        # Write the backup before parsing or importing. A malformed legacy file
        # must fail loudly, never become an apparently empty execution history.
        try:
            with backup.open("xb") as output:
                os.chmod(backup, 0o600)
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
        except FileExistsError:
            if backup.read_bytes() != raw:
                raise RuntimeError("Legacy history backup verification failed")
        entries = json.loads(raw)
        if not isinstance(entries, list):
            raise ValueError("Legacy execution history must be a list")
        for entry in entries:
            self._validate_entry(entry)
            connection.execute(
                "INSERT INTO executions VALUES (?, ?)",
                (entry["execution_id"], json.dumps(entry, default=str)),
            )

    @staticmethod
    def _validate_entry(entry):
        if not isinstance(entry, dict) or not isinstance(entry.get("execution_id"), str) or not entry["execution_id"].strip():
            raise ValueError("Execution record requires a nonempty execution_id")

    def append(self, entry: dict):
        self._validate_entry(entry)
        self.initialize()
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO executions VALUES (?, ?)",
                (entry["execution_id"], json.dumps(entry, default=str)),
            )
            connection.commit()

    def update(self, execution_id: str, updates: dict):
        if "execution_id" in updates and updates["execution_id"] != execution_id:
            raise ValueError("Execution IDs cannot be changed")
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT payload FROM executions WHERE execution_id = ?", (execution_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Execution does not exist")
            entry = json.loads(row[0])
            if entry.get("approval_digest") and set(updates) - {"resolved", "resolved_at"}:
                raise ValueError("Reviewed actions must use transactional action transitions")
            entry.update(updates)
            connection.execute(
                "UPDATE executions SET payload = ? WHERE execution_id = ?",
                (json.dumps(entry, default=str), execution_id),
            )
            connection.commit()

    @staticmethod
    def _action_event(connection, entry, previous):
        from services.action_identity import actor
        event = {"from": previous, "to": entry["status"], "at": datetime.now(timezone.utc).isoformat(),
                 "actor": actor.get(), "approval_digest": entry.get("approval_digest")}
        connection.execute("INSERT INTO action_events (execution_id, payload) VALUES (?, ?)",
                           (entry["execution_id"], json.dumps(event)))

    @staticmethod
    def _save_action(connection, entry, previous):
        connection.execute("UPDATE executions SET payload = ? WHERE execution_id = ?",
                           (json.dumps(entry), entry["execution_id"]))
        ExecutionStore._action_event(connection, entry, previous)

    @staticmethod
    def _lock_action(connection, entry):
        key = entry["lock_key"]
        current = connection.execute("SELECT execution_id FROM action_locks WHERE lock_key = ?", (key,)).fetchone()
        if current and current[0] != entry["execution_id"]:
            raise ValueError("Another pending or uncertain action owns this target; review its history first")
        connection.execute("INSERT OR IGNORE INTO action_locks VALUES (?, ?)", (key, entry["execution_id"]))

    def create_action(self, entry, request_key="", request_hash="", reserve=False):
        self.initialize()
        from services.action_identity import actor
        who = actor.get() if isinstance(actor.get(), dict) else {}
        if not entry.get("proposed_by"):
            entry["proposed_by"] = str(who.get("operator") or "")
        if not entry.get("proposed_by_role") and who.get("role"):
            entry["proposed_by_role"] = str(who.get("role"))
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if request_key:
                old = connection.execute("SELECT request_hash, execution_id FROM action_requests WHERE request_key = ?", (request_key,)).fetchone()
                if old:
                    if old[0] != request_hash:
                        raise ValueError("Idempotency key was already used for a different request")
                    row = connection.execute("SELECT payload FROM executions WHERE execution_id = ?", (old[1],)).fetchone()
                    return json.loads(row[0]), False
            if reserve:
                self._lock_action(connection, entry)
            connection.execute("INSERT INTO executions VALUES (?, ?)", (entry["execution_id"], json.dumps(entry)))
            if request_key:
                connection.execute("INSERT INTO action_requests VALUES (?, ?, ?)", (request_key, request_hash, entry["execution_id"]))
            self._action_event(connection, entry, None)
            connection.commit()
        return entry, True

    def prepare_action(self, execution_id, updates):
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT payload FROM executions WHERE execution_id = ?", (execution_id,)).fetchone()
            if not row:
                raise KeyError("Execution does not exist")
            entry = json.loads(row[0])
            if entry["status"] != "planning":
                raise ValueError("Only a planning action can be prepared")
            entry.update(updates)
            self._save_action(connection, entry, "planning")
            if entry["status"] == "plan_failed":
                connection.execute("DELETE FROM action_locks WHERE execution_id = ?", (execution_id,))
            connection.commit()
        return entry

    def claim_action(
        self,
        execution_id,
        approved,
        digest,
        request_key,
        request_hash,
        job=None,
        *,
        require_distinct_approver: bool = False,
    ):
        self.initialize()
        from services.action_identity import actor
        who = actor.get() if isinstance(actor.get(), dict) else {}
        current_operator = str(who.get("operator") or "").strip()
        distinct_denied_detail = None
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            old = connection.execute("SELECT request_hash, execution_id FROM action_requests WHERE request_key = ?", (request_key,)).fetchone()
            if old:
                if old != (request_hash, execution_id):
                    raise ValueError("Idempotency key was already used for a different request")
                row = connection.execute("SELECT payload FROM executions WHERE execution_id = ?", (execution_id,)).fetchone()
                return json.loads(row[0]), False
            row = connection.execute("SELECT payload FROM executions WHERE execution_id = ?", (execution_id,)).fetchone()
            if not row:
                raise KeyError("Execution does not exist")
            entry = json.loads(row[0])
            if entry.get("status") != "awaiting_approval":
                raise ValueError("Action is not awaiting approval; do not retry mutations automatically")
            if approved and (not entry.get("approval_digest") or entry["approval_digest"] != digest):
                raise ValueError("Approval must match the reviewed digest; legacy actions require a new proposal")
            if approved and require_distinct_approver:
                proposer = str(entry.get("proposed_by") or "").strip()
                if not proposer:
                    ev_row = connection.execute(
                        "SELECT payload FROM action_events WHERE execution_id = ? ORDER BY sequence LIMIT 1",
                        (execution_id,),
                    ).fetchone()
                    if ev_row:
                        ev = json.loads(ev_row[0])
                        ev_actor = ev.get("actor") if isinstance(ev.get("actor"), dict) else {}
                        proposer = str(ev_actor.get("operator") or "").strip()
                if not proposer or not current_operator or proposer.lower() == current_operator.lower():
                    distinct_denied_detail = f"proposer={proposer or 'unknown'}"
                    connection.rollback()
            if distinct_denied_detail is None:
                if approved:
                    self._lock_action(connection, entry)
                    identity = entry['aws_identity']
                    connection.execute("INSERT OR REPLACE INTO metadata VALUES (?, ?)",
                                       (f"cache_revision:{identity['partition']}:{identity['account_id']}", uuid.uuid4().hex))
                if job is not None:
                    from services.jobs import Jobs
                    job['execution_id'] = execution_id
                    Jobs.insert(connection, job)
                    entry['job_id'] = job['job_id']
                actor_stamp = {"approved_by": current_operator} if approved else {"rejected_by": current_operator}
                entry.update(status="applying" if approved else "rejected", decision_key=request_key,
                             approved_at=datetime.now(timezone.utc).isoformat() if approved else None,
                             **actor_stamp)
                connection.execute("INSERT INTO action_requests VALUES (?, ?, ?)", (request_key, request_hash, execution_id))
                self._save_action(connection, entry, "awaiting_approval")
                if not approved:
                    connection.execute("DELETE FROM action_locks WHERE execution_id = ?", (execution_id,))
                connection.commit()
        if distinct_denied_detail is not None:
            self.record_audit_event(
                "distinct_approver_denied",
                outcome="denied",
                actor_name=current_operator or "unknown",
                actor_role=str(who.get("role") or "unknown"),
                actor_kind=str(who.get("kind") or "unknown"),
                resource=f"execution:{execution_id}",
                detail=distinct_denied_detail,
            )
            raise PermissionError("Two-person approval is enabled: the approver must be a different user than the proposer")
        return entry, True

    def finish_action(self, execution_id, status, updates):
        if status not in ("complete", "failed", "uncertain", "invalidated"):
            raise ValueError("Invalid final action state")
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT payload FROM executions WHERE execution_id = ?", (execution_id,)).fetchone()
            entry = json.loads(row[0])
            if entry["status"] != "applying":
                raise ValueError("Action was not claimed")
            entry.update(updates, status=status, finished_at=datetime.now(timezone.utc).isoformat())
            self._save_action(connection, entry, "applying")
            # Failed remote mutations may have partial effects: keep the target locked.
            if status in ("complete", "invalidated"):
                connection.execute("DELETE FROM action_locks WHERE execution_id = ?", (execution_id,))
            connection.commit()
        return entry

    def action_events(self, execution_id):
        self.initialize()
        with self._connection() as connection:
            return [json.loads(row[0]) for row in connection.execute(
                "SELECT payload FROM action_events WHERE execution_id = ? ORDER BY sequence", (execution_id,))]

    def cache_revision(self, partition, account_id):
        self.initialize()
        with self._connection() as connection:
            row = connection.execute("SELECT value FROM metadata WHERE key=?", (f"cache_revision:{partition}:{account_id}",)).fetchone()
        return row[0] if row else ''

    def invalidate_cache(self, partition, account_id):
        self.initialize()
        with self._connection() as connection:
            connection.execute("INSERT OR REPLACE INTO metadata VALUES (?, ?)", (f"cache_revision:{partition}:{account_id}", uuid.uuid4().hex))
            connection.commit()

    def history(self) -> list:
        self.initialize()
        with self._connection() as connection:
            rows = connection.execute("SELECT payload FROM executions ORDER BY rowid").fetchall()
        return [json.loads(row[0]) for row in rows]

    def get(self, execution_id):
        self.initialize()
        with self._connection() as connection:
            row = connection.execute("SELECT payload FROM executions WHERE execution_id = ?", (execution_id,)).fetchone()
        if row is None:
            raise KeyError("Execution does not exist")
        return json.loads(row[0])

    @staticmethod
    def _sanitize_finding(finding: dict) -> dict:
        raw_meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        safe_meta = {}
        for key in ("port", "protocol", "from_port", "to_port"):
            if key in raw_meta and raw_meta[key] is not None:
                safe_meta[key] = raw_meta[key]
        if isinstance(raw_meta.get("sources"), list):
            public_sources = [s for s in raw_meta["sources"] if s in ("0.0.0.0/0", "::/0")]
            if public_sources:
                safe_meta["sources"] = sorted(set(public_sources))
        return {
            "finding_id": finding.get("finding_id"),
            "rule": finding.get("rule"),
            "severity": finding.get("severity"),
            "title": finding.get("title"),
            "resource_type": finding.get("resource_type"),
            "resource_id": finding.get("resource_id"),
            "lifecycle_state": finding.get("lifecycle_state", "active"),
            "metadata": safe_meta,
        }

    def record_scan(self, identity, services):
        """Retain identity/coverage/finding summary evidence, never raw inventory or credentials."""
        self.initialize()
        scan_id = "scan_" + uuid.uuid4().hex
        from services.scan_coverage import assessment
        finding_states = self.active_finding_states_map()
        assessed = assessment({**services, "aws_identity": identity}, finding_states=finding_states)
        findings = [self._sanitize_finding(item) for item in assessed["findings"]]
        recorded_at = datetime.now(timezone.utc).isoformat()
        raw_comp = assessed.get("compliance", {}).get("frameworks", {}) if isinstance(assessed.get("compliance"), dict) else {}
        compact_compliance = {
            fw_id: {
                "passed": fw.get("passed", 0),
                "failed": fw.get("failed", 0),
                "unknown": fw.get("unknown", 0),
                "not_applicable": fw.get("not_applicable", 0),
                "pass_rate_pct": fw.get("pass_rate_pct"),
            }
            for fw_id, fw in raw_comp.items()
            if isinstance(fw, dict)
        }
        record = {
            "scan_id": scan_id,
            "aws_identity": identity,
            "recorded_at": recorded_at,
            "coverage": assessed["coverage"],
            "service_statuses": {name: data.get("status", "error") for name, data in services.items()},
            "findings": findings,
            "total_findings": len(findings),
            "active_findings_count": assessed["active_findings_count"],
            "suppressed_findings_count": assessed["suppressed_findings_count"],
            "severity_counts": assessed["severity_counts"],
            "active_severity_counts": assessed["active_severity_counts"],
            "health_score": assessed["health_score"],
            "compliance_summary": compact_compliance,
        }
        with self._connection() as connection:
            connection.execute("INSERT INTO scans VALUES (?, ?)", (scan_id, json.dumps(record)))
            connection.commit()
        return scan_id

    def get_scan(self, scan_id):
        self.initialize()
        with self._connection() as connection:
            row = connection.execute("SELECT payload FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError("Scan does not exist")
        return json.loads(row[0])

    def list_scans(self, limit: int = 100) -> list:
        self.initialize()
        bounded = max(1, min(int(limit), 500))
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT rowid, payload FROM scans ORDER BY rowid DESC LIMIT ?", (bounded,)
            ).fetchall()
        results = []
        for rowid, payload in rows:
            item = json.loads(payload)
            item["_rowid"] = rowid
            results.append(item)
        return results

    def has_active_lock(self, execution_id: str) -> bool:
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT 1 FROM action_locks WHERE execution_id = ? LIMIT 1", (execution_id,)
            ).fetchone()
        return row is not None

    def check(self):
        """Exercise a real write transaction without retaining probe data."""
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("INSERT OR REPLACE INTO metadata VALUES ('readiness_probe', 'ok')")
            connection.rollback()

    def create_session(
        self,
        token_hash,
        csrf_token,
        operator,
        config_tag,
        expires,
        now,
        previous_hash=None,
        *,
        role="admin",
        auth_source="env",
    ):
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
            if previous_hash:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (previous_hash,))
            connection.execute(
                "INSERT INTO sessions (token_hash, csrf_token, operator, config_tag, expires, role, auth_source) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (token_hash, csrf_token, operator, config_tag, expires, role, auth_source),
            )
            connection.commit()

    def session(self, token_hash, config_tag, now):
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT operator, csrf_token, expires, config_tag, role, auth_source FROM sessions "
                "WHERE token_hash = ? AND expires > ?",
                (token_hash, now),
            ).fetchone()
            if not row:
                return None
            operator, csrf_token, expires, stored_tag, stored_role, auth_source = row
            if auth_source == "env":
                if not config_tag or not secrets.compare_digest(stored_tag, config_tag):
                    return None
                return {
                    "operator": operator,
                    "csrf_token": csrf_token,
                    "expires": expires,
                    "role": stored_role or "admin",
                    "auth_source": "env",
                }
            user_row = connection.execute(
                "SELECT role, credential_tag, disabled FROM users WHERE username = ? AND auth_source = ?",
                (operator, auth_source),
            ).fetchone()
            if not user_row or user_row[2]:
                return None
            live_role, live_tag, _ = user_row
            if not secrets.compare_digest(stored_tag, live_tag):
                return None
            return {
                "operator": operator,
                "csrf_token": csrf_token,
                "expires": expires,
                "role": live_role,
                "auth_source": auth_source,
            }

    def delete_session(self, token_hash):
        self.initialize()
        with self._connection() as connection:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            connection.commit()

    def delete_user_sessions(self, username: str) -> int:
        self.initialize()
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM sessions WHERE operator = ?", (username,))
            connection.commit()
            return cursor.rowcount

    # ── Multi-user RBAC & OIDC storage (Schema v7) ──────────────────────────────

    _USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")

    @classmethod
    def _validate_username(cls, username: str) -> str:
        clean = (username or "").strip() if isinstance(username, str) else ""
        if not cls._USERNAME_RE.fullmatch(clean):
            raise ValueError("Username must be 1-128 characters using letters, digits, '.', '_', '@', or '-'")
        return clean

    @staticmethod
    def _new_credential_tag(username: str, secret_material: str, role: str) -> str:
        return hashlib.sha256(f"{username}:{secret_material}:{role}:{uuid.uuid4().hex}".encode()).hexdigest()

    @staticmethod
    def _user_row_to_dict(row, *, include_secrets: bool = False) -> dict:
        data = {
            "username": row[0],
            "role": row[1],
            "auth_source": row[2],
            "oidc_issuer": row[4],
            "oidc_sub": row[5],
            "email": row[6],
            "display_name": row[7],
            "disabled": bool(row[9]),
            "created_at": row[10],
            "updated_at": row[11],
        }
        if include_secrets:
            data["password_hash"] = row[3]
            data["credential_tag"] = row[8]
        return data

    def create_user(
        self,
        username: str,
        role: str,
        *,
        password_hash: str = "",
        auth_source: str = "local",
        oidc_issuer: str = "",
        oidc_sub: str = "",
        email: str = "",
        display_name: str = "",
        disabled: bool = False,
    ) -> dict:
        from services.rbac import normalize_role
        clean_username = self._validate_username(username)
        norm_role = normalize_role(role)
        if auth_source not in ("local", "oidc"):
            raise ValueError("auth_source must be 'local' or 'oidc'")
        if auth_source == "local" and not password_hash:
            raise ValueError("Local user requires a password_hash")
        if auth_source == "oidc" and (not oidc_issuer.strip() or not oidc_sub.strip()):
            raise ValueError("OIDC user requires oidc_issuer and oidc_sub")
        now_iso = datetime.now(timezone.utc).isoformat()
        cred_tag = self._new_credential_tag(clean_username, password_hash or oidc_sub, norm_role)
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            exists = connection.execute(
                "SELECT 1 FROM users WHERE username = ?", (clean_username,)
            ).fetchone()
            if exists:
                raise ValueError(f"User '{clean_username}' already exists")
            connection.execute(
                "INSERT INTO users "
                "(username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    clean_username,
                    norm_role,
                    auth_source,
                    password_hash,
                    oidc_issuer.strip(),
                    oidc_sub.strip(),
                    (email or "").strip()[:256],
                    (display_name or "").strip()[:128],
                    cred_tag,
                    1 if disabled else 0,
                    now_iso,
                    now_iso,
                ),
            )
            row = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE username = ?",
                (clean_username,),
            ).fetchone()
            connection.commit()
        return self._user_row_to_dict(row)

    def get_user(self, username: str, *, include_secrets: bool = False) -> dict | None:
        clean = (username or "").strip() if isinstance(username, str) else ""
        if not clean:
            return None
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE username = ?",
                (clean,),
            ).fetchone()
        return self._user_row_to_dict(row, include_secrets=include_secrets) if row else None

    def get_user_by_oidc(self, issuer: str, sub: str, *, include_secrets: bool = False) -> dict | None:
        clean_issuer = (issuer or "").strip()
        clean_sub = (sub or "").strip()
        if not clean_issuer or not clean_sub:
            return None
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE oidc_issuer = ? AND oidc_sub = ?",
                (clean_issuer, clean_sub),
            ).fetchone()
        return self._user_row_to_dict(row, include_secrets=include_secrets) if row else None

    def list_users(self) -> list[dict]:
        self.initialize()
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users ORDER BY username"
            ).fetchall()
        return [self._user_row_to_dict(row) for row in rows]

    def has_active_local_users(self) -> bool:
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT 1 FROM users WHERE auth_source = 'local' AND disabled = 0 AND password_hash != '' LIMIT 1"
            ).fetchone()
        return row is not None

    def active_admin_count(self) -> int:
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0"
            ).fetchone()
        return int(row[0]) if row else 0

    def update_user(
        self,
        username: str,
        *,
        role: str | None = None,
        password_hash: str | None = None,
        email: str | None = None,
        display_name: str | None = None,
        disabled: bool | None = None,
        env_admin_active: bool = False,
    ) -> dict:
        from services.rbac import normalize_role
        clean = self._validate_username(username)
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE username = ?",
                (clean,),
            ).fetchone()
            if not row:
                raise KeyError(f"User '{clean}' does not exist")
            new_role = normalize_role(role) if role is not None else row[1]
            new_disabled = bool(disabled) if disabled is not None else bool(row[9])
            if row[1] == "admin" and not bool(row[9]) and (new_role != "admin" or new_disabled):
                other_admins = connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND username != ?",
                    (clean,),
                ).fetchone()[0]
                if other_admins == 0 and not env_admin_active:
                    raise ValueError("Cannot disable or demote the last active admin account")
            new_pw_hash = row[3]
            if password_hash is not None:
                if row[2] != "local":
                    raise ValueError("Cannot set a local password for an OIDC user")
                new_pw_hash = password_hash
            new_email = (email.strip()[:256]) if email is not None else row[6]
            new_display = (display_name.strip()[:128]) if display_name is not None else row[7]
            rotate = (
                new_role != row[1]
                or new_disabled != bool(row[9])
                or (password_hash is not None and password_hash != row[3])
            )
            new_tag = self._new_credential_tag(clean, new_pw_hash or row[5], new_role) if rotate else row[8]
            now_iso = datetime.now(timezone.utc).isoformat()
            connection.execute(
                "UPDATE users SET role = ?, password_hash = ?, email = ?, display_name = ?, "
                "credential_tag = ?, disabled = ?, updated_at = ? WHERE username = ?",
                (new_role, new_pw_hash, new_email, new_display, new_tag, 1 if new_disabled else 0, now_iso, clean),
            )
            if rotate:
                connection.execute("DELETE FROM sessions WHERE operator = ? AND auth_source = ?", (clean, row[2]))
            updated = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE username = ?",
                (clean,),
            ).fetchone()
            connection.commit()
        return self._user_row_to_dict(updated)

    def delete_user(self, username: str, *, env_admin_active: bool = False) -> bool:
        clean = self._validate_username(username)
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT role, disabled, auth_source FROM users WHERE username = ?",
                (clean,),
            ).fetchone()
            if not row:
                return False
            if row[0] == "admin" and not bool(row[1]):
                other_admins = connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND username != ?",
                    (clean,),
                ).fetchone()[0]
                if other_admins == 0 and not env_admin_active:
                    raise ValueError("Cannot delete the last active admin account")
            connection.execute("DELETE FROM sessions WHERE operator = ? AND auth_source = ?", (clean, row[2]))
            connection.execute("DELETE FROM users WHERE username = ?", (clean,))
            connection.commit()
        return True

    def upsert_oidc_user(
        self,
        *,
        issuer: str,
        sub: str,
        preferred_username: str,
        role: str,
        email: str = "",
        display_name: str = "",
        auto_provision: bool = True,
    ) -> dict:
        """Sync or provision an OIDC user; returns user dict including credential_tag."""
        from services.rbac import normalize_role
        clean_issuer = (issuer or "").strip()
        clean_sub = (sub or "").strip()
        if not clean_issuer or not clean_sub:
            raise ValueError("OIDC identity requires issuer and subject")
        norm_role = normalize_role(role)
        now_iso = datetime.now(timezone.utc).isoformat()
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE oidc_issuer = ? AND oidc_sub = ?",
                (clean_issuer, clean_sub),
            ).fetchone()
            if row:
                if row[9]:
                    raise PermissionError("User account is disabled")
                new_tag = (
                    self._new_credential_tag(row[0], clean_sub, norm_role)
                    if row[1] != norm_role
                    else row[8]
                )
                connection.execute(
                    "UPDATE users SET role = ?, email = ?, display_name = ?, credential_tag = ?, updated_at = ? "
                    "WHERE username = ?",
                    (
                        norm_role,
                        (email or row[6]).strip()[:256],
                        (display_name or row[7]).strip()[:128],
                        new_tag,
                        now_iso,
                        row[0],
                    ),
                )
                if row[1] != norm_role:
                    connection.execute("DELETE FROM sessions WHERE operator = ? AND auth_source = 'oidc'", (row[0],))
                updated = connection.execute(
                    "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                    "email, display_name, credential_tag, disabled, created_at, updated_at "
                    "FROM users WHERE username = ?",
                    (row[0],),
                ).fetchone()
                connection.commit()
                return self._user_row_to_dict(updated, include_secrets=True)
            if not auto_provision:
                raise PermissionError("OIDC auto-provisioning is disabled; ask an admin to register your account")
            # Derive a safe unique username
            raw_candidate = (preferred_username or email or "").strip()
            sanitized = re.sub(r"[^A-Za-z0-9._@-]+", "_", raw_candidate).strip("._-")[:100]
            if not sanitized:
                sanitized = "oidc_" + hashlib.sha256(f"{clean_issuer}:{clean_sub}".encode()).hexdigest()[:12]
            candidate = sanitized
            if connection.execute("SELECT 1 FROM users WHERE username = ?", (candidate,)).fetchone():
                suffix = hashlib.sha256(f"{clean_issuer}:{clean_sub}".encode()).hexdigest()[:8]
                candidate = f"{sanitized[:115]}-{suffix}"
            cred_tag = self._new_credential_tag(candidate, clean_sub, norm_role)
            connection.execute(
                "INSERT INTO users "
                "(username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at) "
                "VALUES (?, ?, 'oidc', '', ?, ?, ?, ?, ?, 0, ?, ?)",
                (
                    candidate,
                    norm_role,
                    clean_issuer,
                    clean_sub,
                    (email or "").strip()[:256],
                    (display_name or "").strip()[:128],
                    cred_tag,
                    now_iso,
                    now_iso,
                ),
            )
            created = connection.execute(
                "SELECT username, role, auth_source, password_hash, oidc_issuer, oidc_sub, "
                "email, display_name, credential_tag, disabled, created_at, updated_at "
                "FROM users WHERE username = ?",
                (candidate,),
            ).fetchone()
            connection.commit()
            return self._user_row_to_dict(created, include_secrets=True)

    def record_audit_event(
        self,
        event_type: str,
        *,
        outcome: str,
        actor_name: str = "",
        actor_role: str = "",
        actor_kind: str = "",
        resource: str = "",
        detail: str = "",
    ) -> dict:
        self.initialize()
        recorded_at = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            cursor = connection.execute(
                "INSERT INTO audit_events "
                "(recorded_at, actor, actor_role, actor_kind, event_type, resource, outcome, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    recorded_at,
                    (actor_name or "unknown")[:128],
                    (actor_role or "none")[:32],
                    (actor_kind or "unknown")[:32],
                    (event_type or "event")[:64],
                    (resource or "")[:256],
                    (outcome or "unknown")[:32],
                    (detail or "")[:500],
                ),
            )
            seq = cursor.lastrowid
            connection.commit()
        return {
            "sequence": seq,
            "recorded_at": recorded_at,
            "actor": (actor_name or "unknown")[:128],
            "actor_role": (actor_role or "none")[:32],
            "actor_kind": (actor_kind or "unknown")[:32],
            "event_type": (event_type or "event")[:64],
            "resource": (resource or "")[:256],
            "outcome": (outcome or "unknown")[:32],
            "detail": (detail or "")[:500],
        }

    def list_audit_events(
        self,
        limit: int = 100,
        *,
        event_type: str = "",
        actor_name: str = "",
    ) -> list[dict]:
        bounded = max(1, min(int(limit), 500))
        self.initialize()
        clauses = []
        params: list = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.strip())
        if actor_name:
            clauses.append("actor = ?")
            params.append(actor_name.strip())
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        params.append(bounded)
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT sequence, recorded_at, actor, actor_role, actor_kind, event_type, resource, outcome, detail "
                f"FROM audit_events {where}ORDER BY sequence DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [
            {
                "sequence": r[0],
                "recorded_at": r[1],
                "actor": r[2],
                "actor_role": r[3],
                "actor_kind": r[4],
                "event_type": r[5],
                "resource": r[6],
                "outcome": r[7],
                "detail": r[8],
            }
            for r in rows
        ]

    def create_oidc_state(
        self,
        state_hash: str,
        binding_hash: str,
        nonce: str,
        code_verifier: str,
        redirect_after: str,
        expires: float,
        now: float,
    ) -> None:
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM oidc_states WHERE expires <= ?", (now,))
            connection.execute(
                "INSERT INTO oidc_states (state_hash, binding_hash, nonce, code_verifier, redirect_after, expires) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (state_hash, binding_hash, nonce, code_verifier, redirect_after, expires),
            )
            connection.commit()

    def consume_oidc_state(self, state_hash: str, binding_hash: str, now: float) -> dict | None:
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM oidc_states WHERE expires <= ?", (now,))
            row = connection.execute(
                "SELECT binding_hash, nonce, code_verifier, redirect_after, expires "
                "FROM oidc_states WHERE state_hash = ? AND expires > ?",
                (state_hash, now),
            ).fetchone()
            if not row:
                connection.commit()
                return None
            # Single-use: always delete once looked up.
            connection.execute("DELETE FROM oidc_states WHERE state_hash = ?", (state_hash,))
            connection.commit()
        if not binding_hash or not secrets.compare_digest(row[0], binding_hash):
            return None
        return {
            "nonce": row[1],
            "code_verifier": row[2],
            "redirect_after": row[3],
            "expires": row[4],
        }

    def allow_login_attempt(self, source, now):
        """Atomic rate limits: 10 attempts/source and 60 total per five minutes."""
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM login_attempts WHERE window_start <= ?", (now - 300,))
            for key, limit in ((source, 10), ("global", 60)):
                row = connection.execute("SELECT attempts FROM login_attempts WHERE source = ?", (key,)).fetchone()
                if row and row[0] >= limit:
                    connection.rollback()
                    return False
            for key in (source, "global"):
                connection.execute(
                    "INSERT INTO login_attempts VALUES (?, ?, 1) "
                    "ON CONFLICT(source) DO UPDATE SET attempts = attempts + 1", (key, now),
                )
            connection.commit()
        return True

    def clear_login_attempts(self, source):
        self.initialize()
        with self._connection() as connection:
            connection.execute("DELETE FROM login_attempts WHERE source = ?", (source,))
            connection.commit()

    @staticmethod
    def _normalize_utc(value: str | None) -> datetime | None:
        if not isinstance(value, str) or not value.strip():
            return None
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @classmethod
    def _finding_state_row_to_dict(cls, row, now_dt: datetime) -> dict:
        expires_at = row[10]
        is_expired = False
        if expires_at:
            try:
                exp_dt = cls._normalize_utc(expires_at)
                is_expired = exp_dt is not None and exp_dt <= now_dt
            except ValueError:
                is_expired = True
        return {
            "finding_id": row[0],
            "account_id": row[1],
            "region": row[2],
            "rule": row[3],
            "resource_id": row[4],
            "state": row[5],
            "reason": row[6],
            "actor": row[7],
            "created_at": row[8],
            "updated_at": row[9],
            "expires_at": expires_at,
            "is_expired": is_expired,
        }

    def set_finding_state(
        self,
        finding_id: str,
        state: str,
        reason: str = "",
        *,
        actor: str = "",
        account_id: str = "",
        region: str = "",
        rule: str = "",
        resource_id: str = "",
        expires_at: str | None = None,
        now: datetime | None = None,
    ) -> dict:
        fid = (finding_id or "").strip() if isinstance(finding_id, str) else ""
        if not fid or len(fid) > 128:
            raise ValueError("finding_id must be a non-empty string up to 128 characters")
        norm_state = (state or "").strip().lower() if isinstance(state, str) else ""
        if norm_state == "active":
            cleared = self.clear_finding_state(fid)
            return {"finding_id": fid, "state": "active", "cleared": cleared}
        if norm_state not in ("acknowledged", "suppressed"):
            raise ValueError("state must be 'active', 'acknowledged', or 'suppressed'")
        clean_reason = (reason or "").strip() if isinstance(reason, str) else ""
        if not clean_reason or len(clean_reason) > 1000:
            raise ValueError("reason is required (1-1000 characters) when acknowledging or suppressing a finding")

        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        normalized_expiry = None
        if expires_at is not None and str(expires_at).strip():
            try:
                exp_dt = self._normalize_utc(str(expires_at))
            except ValueError as exc:
                raise ValueError("expires_at must be a valid ISO-8601 timestamp") from exc
            if exp_dt is None or exp_dt <= now_dt:
                raise ValueError("expires_at must be in the future")
            normalized_expiry = exp_dt.isoformat()

        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT created_at, account_id, region, rule, resource_id FROM finding_states WHERE finding_id = ?",
                (fid,),
            ).fetchone()
            created_at = existing[0] if existing else now_iso
            final_account = (account_id or "").strip() or (existing[1] if existing else "")
            final_region = (region or "").strip() or (existing[2] if existing else "")
            final_rule = (rule or "").strip() or (existing[3] if existing else "")
            final_resource = (resource_id or "").strip() or (existing[4] if existing else "")
            final_actor = (actor or "").strip()
            connection.execute(
                "INSERT INTO finding_states "
                "(finding_id, account_id, region, rule, resource_id, state, reason, actor, created_at, updated_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(finding_id) DO UPDATE SET "
                "account_id = excluded.account_id, region = excluded.region, rule = excluded.rule, "
                "resource_id = excluded.resource_id, state = excluded.state, reason = excluded.reason, "
                "actor = excluded.actor, updated_at = excluded.updated_at, expires_at = excluded.expires_at",
                (
                    fid, final_account, final_region, final_rule, final_resource,
                    norm_state, clean_reason, final_actor, created_at, now_iso, normalized_expiry,
                ),
            )
            row = connection.execute(
                "SELECT finding_id, account_id, region, rule, resource_id, state, reason, actor, created_at, updated_at, expires_at "
                "FROM finding_states WHERE finding_id = ?",
                (fid,),
            ).fetchone()
            connection.commit()
        return self._finding_state_row_to_dict(row, now_dt)

    def clear_finding_state(self, finding_id: str) -> bool:
        fid = (finding_id or "").strip() if isinstance(finding_id, str) else ""
        if not fid:
            raise ValueError("finding_id must be a non-empty string")
        self.initialize()
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM finding_states WHERE finding_id = ?", (fid,))
            connection.commit()
            return cursor.rowcount > 0

    def get_finding_state(self, finding_id: str, *, now: datetime | None = None) -> dict | None:
        fid = (finding_id or "").strip() if isinstance(finding_id, str) else ""
        if not fid:
            return None
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT finding_id, account_id, region, rule, resource_id, state, reason, actor, created_at, updated_at, expires_at "
                "FROM finding_states WHERE finding_id = ?",
                (fid,),
            ).fetchone()
        return self._finding_state_row_to_dict(row, now_dt) if row else None

    def list_finding_states(
        self,
        *,
        include_expired: bool = False,
        account_id: str = "",
        now: datetime | None = None,
    ) -> list[dict]:
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        self.initialize()
        with self._connection() as connection:
            if account_id:
                rows = connection.execute(
                    "SELECT finding_id, account_id, region, rule, resource_id, state, reason, actor, created_at, updated_at, expires_at "
                    "FROM finding_states WHERE account_id = ? ORDER BY updated_at DESC",
                    (account_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT finding_id, account_id, region, rule, resource_id, state, reason, actor, created_at, updated_at, expires_at "
                    "FROM finding_states ORDER BY updated_at DESC"
                ).fetchall()
        records = [self._finding_state_row_to_dict(row, now_dt) for row in rows]
        if include_expired:
            return records
        return [rec for rec in records if not rec["is_expired"]]

    def active_finding_states_map(self, *, now: datetime | None = None) -> dict[str, dict]:
        return {
            rec["finding_id"]: rec
            for rec in self.list_finding_states(include_expired=False, now=now)
        }

    # ── Cross-account AWS registry, scheduled jobs & notifications (Schema v8) ──

    _ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
    _REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
    _ROLE_ARN_RE = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
    SCHEDULED_OPERATIONS = ("full_aws_scan", "estimate_costs")

    @classmethod
    def _validate_account_id(cls, account_id: str) -> str:
        clean = (account_id or "").strip() if isinstance(account_id, str) else ""
        if not cls._ACCOUNT_ID_RE.fullmatch(clean):
            raise ValueError("account_id must be a 12-digit AWS account ID")
        return clean

    @classmethod
    def _validate_region(cls, region: str) -> str:
        clean = (region or "").strip() if isinstance(region, str) else ""
        if not cls._REGION_RE.fullmatch(clean):
            raise ValueError("region must be a valid AWS region (e.g. us-east-1)")
        return clean

    @classmethod
    def _validate_role_arn(cls, arn: str, expected_account_id: str, *, label: str) -> tuple[str, str]:
        clean = (arn or "").strip() if isinstance(arn, str) else ""
        match = cls._ROLE_ARN_RE.fullmatch(clean)
        if not match:
            raise ValueError(f"{label} must be a valid AWS IAM role ARN")
        partition, arn_account = match.group(1), match.group(2)
        if arn_account != expected_account_id:
            raise ValueError(f"{label} account ID ({arn_account}) must match account_id ({expected_account_id})")
        return clean, partition

    @staticmethod
    def _validate_external_id(external_id: str) -> str:
        clean = (external_id or "").strip() if isinstance(external_id, str) else ""
        if not clean:
            return secrets.token_urlsafe(24)
        if not 8 <= len(clean) <= 256 or any(ch.isspace() for ch in clean):
            raise ValueError("external_id must be 8-256 non-whitespace characters")
        return clean

    @staticmethod
    def _aws_account_row_to_dict(row, *, include_secrets: bool = False) -> dict:
        data = {
            "account_id": row[0],
            "display_name": row[1],
            "read_role_arn": row[2],
            "write_role_arn": row[3],
            "write_enabled": bool(row[3]),
            "external_id_configured": bool(row[4]),
            "default_region": row[5],
            "partition": row[6],
            "enabled": bool(row[7]),
            "created_at": row[8],
            "updated_at": row[9],
        }
        if include_secrets:
            data["external_id"] = row[4]
        return data

    def register_aws_account(
        self,
        account_id: str,
        display_name: str,
        read_role_arn: str,
        *,
        write_role_arn: str = "",
        external_id: str = "",
        default_region: str = "us-east-1",
        enabled: bool = True,
    ) -> dict:
        clean_id = self._validate_account_id(account_id)
        clean_name = (display_name or "").strip() if isinstance(display_name, str) else ""
        if not clean_name or len(clean_name) > 128:
            raise ValueError("display_name must be 1-128 characters")
        clean_region = self._validate_region(default_region)
        clean_read_arn, partition = self._validate_role_arn(read_role_arn, clean_id, label="read_role_arn")
        clean_write_arn = ""
        if write_role_arn and write_role_arn.strip():
            clean_write_arn, write_partition = self._validate_role_arn(write_role_arn, clean_id, label="write_role_arn")
            if write_partition != partition:
                raise ValueError("write_role_arn partition must match read_role_arn partition")
        clean_ext = self._validate_external_id(external_id)
        now_iso = datetime.now(timezone.utc).isoformat()
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM aws_accounts WHERE account_id = ?", (clean_id,)).fetchone():
                raise ValueError(f"AWS account '{clean_id}' is already registered")
            connection.execute(
                "INSERT INTO aws_accounts "
                "(account_id, display_name, read_role_arn, write_role_arn, external_id, "
                "default_region, partition, enabled, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    clean_id,
                    clean_name,
                    clean_read_arn,
                    clean_write_arn,
                    clean_ext,
                    clean_region,
                    partition,
                    1 if enabled else 0,
                    now_iso,
                    now_iso,
                ),
            )
            row = connection.execute(
                "SELECT account_id, display_name, read_role_arn, write_role_arn, external_id, "
                "default_region, partition, enabled, created_at, updated_at "
                "FROM aws_accounts WHERE account_id = ?",
                (clean_id,),
            ).fetchone()
            connection.commit()
        return self._aws_account_row_to_dict(row, include_secrets=True)

    def get_aws_account(self, account_id: str, *, include_secrets: bool = False) -> dict | None:
        clean = (account_id or "").strip() if isinstance(account_id, str) else ""
        if not clean:
            return None
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT account_id, display_name, read_role_arn, write_role_arn, external_id, "
                "default_region, partition, enabled, created_at, updated_at "
                "FROM aws_accounts WHERE account_id = ?",
                (clean,),
            ).fetchone()
        return self._aws_account_row_to_dict(row, include_secrets=include_secrets) if row else None

    def list_aws_accounts(self, *, enabled_only: bool = False) -> list[dict]:
        self.initialize()
        with self._connection() as connection:
            query = (
                "SELECT account_id, display_name, read_role_arn, write_role_arn, external_id, "
                "default_region, partition, enabled, created_at, updated_at "
                "FROM aws_accounts "
                + ("WHERE enabled = 1 " if enabled_only else "")
                + "ORDER BY display_name, account_id"
            )
            rows = connection.execute(query).fetchall()
        return [self._aws_account_row_to_dict(row, include_secrets=False) for row in rows]

    def update_aws_account(
        self,
        account_id: str,
        *,
        display_name: str | None = None,
        read_role_arn: str | None = None,
        write_role_arn: str | None = None,
        external_id: str | None = None,
        rotate_external_id: bool = False,
        default_region: str | None = None,
        enabled: bool | None = None,
    ) -> dict:
        clean_id = self._validate_account_id(account_id)
        self.initialize()
        reveal_ext = False
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT account_id, display_name, read_role_arn, write_role_arn, external_id, "
                "default_region, partition, enabled, created_at, updated_at "
                "FROM aws_accounts WHERE account_id = ?",
                (clean_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"AWS account '{clean_id}' does not exist")
            new_name = row[1]
            if display_name is not None:
                clean_name = display_name.strip()
                if not clean_name or len(clean_name) > 128:
                    raise ValueError("display_name must be 1-128 characters")
                new_name = clean_name
            new_read_arn, new_partition = row[2], row[6]
            if read_role_arn is not None:
                new_read_arn, new_partition = self._validate_role_arn(read_role_arn, clean_id, label="read_role_arn")
            new_write_arn = row[3]
            if write_role_arn is not None:
                if write_role_arn.strip():
                    new_write_arn, write_part = self._validate_role_arn(write_role_arn, clean_id, label="write_role_arn")
                    if write_part != new_partition:
                        raise ValueError("write_role_arn partition must match read_role_arn partition")
                else:
                    new_write_arn = ""
            new_ext = row[4]
            if rotate_external_id:
                new_ext = secrets.token_urlsafe(24)
                reveal_ext = True
            elif external_id is not None:
                new_ext = self._validate_external_id(external_id)
                reveal_ext = True
            new_region = self._validate_region(default_region) if default_region is not None else row[5]
            new_enabled = bool(enabled) if enabled is not None else bool(row[7])
            now_iso = datetime.now(timezone.utc).isoformat()
            connection.execute(
                "UPDATE aws_accounts SET display_name = ?, read_role_arn = ?, write_role_arn = ?, "
                "external_id = ?, default_region = ?, partition = ?, enabled = ?, updated_at = ? "
                "WHERE account_id = ?",
                (
                    new_name,
                    new_read_arn,
                    new_write_arn,
                    new_ext,
                    new_region,
                    new_partition,
                    1 if new_enabled else 0,
                    now_iso,
                    clean_id,
                ),
            )
            updated = connection.execute(
                "SELECT account_id, display_name, read_role_arn, write_role_arn, external_id, "
                "default_region, partition, enabled, created_at, updated_at "
                "FROM aws_accounts WHERE account_id = ?",
                (clean_id,),
            ).fetchone()
            connection.commit()
        return self._aws_account_row_to_dict(updated, include_secrets=reveal_ext)

    def delete_aws_account(self, account_id: str) -> bool:
        clean_id = self._validate_account_id(account_id)
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            active_sched = connection.execute(
                "SELECT 1 FROM scheduled_jobs WHERE account_id = ? AND enabled = 1 LIMIT 1",
                (clean_id,),
            ).fetchone()
            if active_sched:
                raise ValueError("Disable or delete active schedules targeting this AWS account before removing it")
            cursor = connection.execute("DELETE FROM aws_accounts WHERE account_id = ?", (clean_id,))
            connection.commit()
            return cursor.rowcount > 0

    @staticmethod
    def _schedule_row_to_dict(row) -> dict:
        try:
            high_ids = json.loads(row[15]) if row[15] else []
            if not isinstance(high_ids, list):
                high_ids = []
        except ValueError:
            high_ids = []
        return {
            "schedule_id": row[0],
            "name": row[1],
            "operation": row[2],
            "account_id": row[3],
            "region": row[4],
            "interval_minutes": int(row[5]),
            "enabled": bool(row[6]),
            "notify_on_new_high": bool(row[7]),
            "notify_on_budget_alert": bool(row[8]),
            "cost_anomaly_pct": row[9],
            "next_run_at": row[10],
            "last_run_at": row[11],
            "last_job_id": row[12],
            "last_status": row[13],
            "last_notified_at": row[14],
            "last_high_finding_ids": high_ids,
            "created_by": row[16],
            "created_at": row[17],
            "updated_at": row[18],
        }

    def create_schedule(
        self,
        name: str,
        operation: str,
        *,
        account_id: str = "",
        region: str = "us-east-1",
        interval_minutes: int = 60,
        enabled: bool = True,
        notify_on_new_high: bool = True,
        notify_on_budget_alert: bool = True,
        cost_anomaly_pct: float | None = None,
        run_immediately: bool = False,
        created_by: str = "",
        now: float | None = None,
    ) -> dict:
        import time as _time
        clean_name = (name or "").strip() if isinstance(name, str) else ""
        if not clean_name or len(clean_name) > 128:
            raise ValueError("Schedule name must be 1-128 characters")
        clean_op = (operation or "").strip()
        if clean_op not in self.SCHEDULED_OPERATIONS:
            raise ValueError(f"Scheduled operation must be read-only: {', '.join(self.SCHEDULED_OPERATIONS)}")
        clean_region = self._validate_region(region)
        clean_account = self._validate_account_id(account_id) if (account_id and account_id.strip()) else ""
        if not isinstance(interval_minutes, int) or isinstance(interval_minutes, bool) or not 5 <= interval_minutes <= 10080:
            raise ValueError("interval_minutes must be an integer between 5 and 10080 (7 days)")
        anomaly = None
        if cost_anomaly_pct is not None:
            anomaly = float(cost_anomaly_pct)
            if not 1.0 <= anomaly <= 1000.0:
                raise ValueError("cost_anomaly_pct must be between 1 and 1000")
        current = _time.time() if now is None else float(now)
        next_run = current if run_immediately else current + interval_minutes * 60
        schedule_id = "sched_" + uuid.uuid4().hex[:16]
        now_iso = datetime.now(timezone.utc).isoformat()
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if clean_account:
                acct = connection.execute(
                    "SELECT enabled FROM aws_accounts WHERE account_id = ?",
                    (clean_account,),
                ).fetchone()
                if acct is not None and not acct[0]:
                    raise ValueError(f"AWS account '{clean_account}' is disabled")
            connection.execute(
                "INSERT INTO scheduled_jobs "
                "(schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, '[]', ?, ?, ?)",
                (
                    schedule_id,
                    clean_name,
                    clean_op,
                    clean_account,
                    clean_region,
                    interval_minutes,
                    1 if enabled else 0,
                    1 if notify_on_new_high else 0,
                    1 if notify_on_budget_alert else 0,
                    anomaly,
                    next_run,
                    (created_by or "").strip()[:128],
                    now_iso,
                    now_iso,
                ),
            )
            row = connection.execute(
                "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at FROM scheduled_jobs WHERE schedule_id = ?",
                (schedule_id,),
            ).fetchone()
            connection.commit()
        return self._schedule_row_to_dict(row)

    def get_schedule(self, schedule_id: str) -> dict | None:
        clean = (schedule_id or "").strip() if isinstance(schedule_id, str) else ""
        if not clean:
            return None
        self.initialize()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at FROM scheduled_jobs WHERE schedule_id = ?",
                (clean,),
            ).fetchone()
        return self._schedule_row_to_dict(row) if row else None

    def list_schedules(self) -> list[dict]:
        self.initialize()
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at FROM scheduled_jobs ORDER BY created_at DESC"
            ).fetchall()
        return [self._schedule_row_to_dict(r) for r in rows]

    def update_schedule(
        self,
        schedule_id: str,
        *,
        name: str | None = None,
        interval_minutes: int | None = None,
        enabled: bool | None = None,
        notify_on_new_high: bool | None = None,
        notify_on_budget_alert: bool | None = None,
        cost_anomaly_pct: float | None = None,
        clear_cost_anomaly_pct: bool = False,
        now: float | None = None,
    ) -> dict:
        import time as _time
        clean_id = (schedule_id or "").strip()
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at FROM scheduled_jobs WHERE schedule_id = ?",
                (clean_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"Schedule '{clean_id}' does not exist")
            new_name = row[1]
            if name is not None:
                trimmed = name.strip()
                if not trimmed or len(trimmed) > 128:
                    raise ValueError("Schedule name must be 1-128 characters")
                new_name = trimmed
            new_interval = int(row[5])
            new_next = float(row[10])
            if interval_minutes is not None:
                if not isinstance(interval_minutes, int) or isinstance(interval_minutes, bool) or not 5 <= interval_minutes <= 10080:
                    raise ValueError("interval_minutes must be an integer between 5 and 10080 (7 days)")
                new_interval = interval_minutes
                current = _time.time() if now is None else float(now)
                new_next = min(new_next, current + new_interval * 60)
            new_enabled = bool(enabled) if enabled is not None else bool(row[6])
            new_high = bool(notify_on_new_high) if notify_on_new_high is not None else bool(row[7])
            new_budget = bool(notify_on_budget_alert) if notify_on_budget_alert is not None else bool(row[8])
            new_anomaly = None if clear_cost_anomaly_pct else row[9]
            if cost_anomaly_pct is not None and not clear_cost_anomaly_pct:
                val = float(cost_anomaly_pct)
                if not 1.0 <= val <= 1000.0:
                    raise ValueError("cost_anomaly_pct must be between 1 and 1000")
                new_anomaly = val
            now_iso = datetime.now(timezone.utc).isoformat()
            connection.execute(
                "UPDATE scheduled_jobs SET name = ?, interval_minutes = ?, enabled = ?, "
                "notify_on_new_high = ?, notify_on_budget_alert = ?, cost_anomaly_pct = ?, "
                "next_run_at = ?, updated_at = ? WHERE schedule_id = ?",
                (
                    new_name,
                    new_interval,
                    1 if new_enabled else 0,
                    1 if new_high else 0,
                    1 if new_budget else 0,
                    new_anomaly,
                    new_next,
                    now_iso,
                    clean_id,
                ),
            )
            updated = connection.execute(
                "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at FROM scheduled_jobs WHERE schedule_id = ?",
                (clean_id,),
            ).fetchone()
            connection.commit()
        return self._schedule_row_to_dict(updated)

    def delete_schedule(self, schedule_id: str) -> bool:
        clean = (schedule_id or "").strip()
        if not clean:
            return False
        self.initialize()
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM scheduled_jobs WHERE schedule_id = ?", (clean,))
            connection.commit()
            return cursor.rowcount > 0

    def claim_due_schedule(self, now: float | None = None) -> dict | None:
        """Atomically lease-advance one due enabled schedule if no active job is running for it."""
        import time as _time
        current = _time.time() if now is None else float(now)
        now_iso = datetime.now(timezone.utc).isoformat()
        self.initialize()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                "created_by, created_at, updated_at "
                "FROM scheduled_jobs WHERE enabled = 1 AND next_run_at <= ? ORDER BY next_run_at ASC",
                (current,),
            ).fetchall()
            for row in rows:
                schedule_id, last_job_id, interval_minutes = row[0], row[12], int(row[5])
                if last_job_id:
                    active = connection.execute(
                        "SELECT status FROM jobs WHERE job_id = ?", (last_job_id,)
                    ).fetchone()
                    if active and active[0] in ("queued", "running"):
                        continue
                next_run = current + interval_minutes * 60
                connection.execute(
                    "UPDATE scheduled_jobs SET next_run_at = ?, last_run_at = ?, updated_at = ? "
                    "WHERE schedule_id = ?",
                    (next_run, current, now_iso, schedule_id),
                )
                updated = connection.execute(
                    "SELECT schedule_id, name, operation, account_id, region, interval_minutes, enabled, "
                    "notify_on_new_high, notify_on_budget_alert, cost_anomaly_pct, next_run_at, "
                    "last_run_at, last_job_id, last_status, last_notified_at, last_high_finding_ids, "
                    "created_by, created_at, updated_at FROM scheduled_jobs WHERE schedule_id = ?",
                    (schedule_id,),
                ).fetchone()
                connection.commit()
                return self._schedule_row_to_dict(updated)
            connection.rollback()
        return None

    def update_schedule_run(
        self,
        schedule_id: str,
        *,
        last_job_id: str | None = None,
        last_status: str | None = None,
        last_notified_at: float | None = None,
        last_high_finding_ids: list[str] | None = None,
    ) -> None:
        self.initialize()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT last_job_id, last_status, last_notified_at, last_high_finding_ids "
                "FROM scheduled_jobs WHERE schedule_id = ?",
                (schedule_id,),
            ).fetchone()
            if not row:
                connection.rollback()
                return
            connection.execute(
                "UPDATE scheduled_jobs SET last_job_id = ?, last_status = ?, last_notified_at = ?, "
                "last_high_finding_ids = ?, updated_at = ? WHERE schedule_id = ?",
                (
                    last_job_id if last_job_id is not None else row[0],
                    last_status if last_status is not None else row[1],
                    last_notified_at if last_notified_at is not None else row[2],
                    json.dumps(sorted(set(last_high_finding_ids))) if last_high_finding_ids is not None else row[3],
                    now_iso,
                    schedule_id,
                ),
            )
            connection.commit()

    def record_notification_delivery(
        self,
        event_type: str,
        *,
        status: str,
        schedule_id: str = "",
        job_id: str = "",
        account_id: str = "",
        region: str = "",
        severity: str = "HIGH",
        http_status: int | None = None,
        summary: str = "",
    ) -> dict:
        self.initialize()
        delivery_id = "ntf_" + uuid.uuid4().hex[:16]
        recorded_at = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO notification_deliveries "
                "(delivery_id, schedule_id, job_id, account_id, region, event_type, "
                "severity, status, http_status, summary, recorded_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    delivery_id,
                    (schedule_id or "")[:64],
                    (job_id or "")[:64],
                    (account_id or "")[:32],
                    (region or "")[:64],
                    (event_type or "alert")[:64],
                    (severity or "HIGH")[:16],
                    (status or "unknown")[:32],
                    int(http_status) if http_status is not None else None,
                    (summary or "")[:500],
                    recorded_at,
                ),
            )
            connection.commit()
        return {
            "delivery_id": delivery_id,
            "schedule_id": (schedule_id or "")[:64],
            "job_id": (job_id or "")[:64],
            "account_id": (account_id or "")[:32],
            "region": (region or "")[:64],
            "event_type": (event_type or "alert")[:64],
            "severity": (severity or "HIGH")[:16],
            "status": (status or "unknown")[:32],
            "http_status": int(http_status) if http_status is not None else None,
            "summary": (summary or "")[:500],
            "recorded_at": recorded_at,
        }

    def list_notification_deliveries(
        self,
        limit: int = 50,
        *,
        schedule_id: str = "",
        account_id: str = "",
    ) -> list[dict]:
        bounded = max(1, min(int(limit), 200))
        self.initialize()
        clauses = []
        params: list = []
        if schedule_id:
            clauses.append("schedule_id = ?")
            params.append(schedule_id.strip())
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id.strip())
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        params.append(bounded)
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT delivery_id, schedule_id, job_id, account_id, region, event_type, "
                "severity, status, http_status, summary, recorded_at "
                f"FROM notification_deliveries {where}ORDER BY rowid DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [
            {
                "delivery_id": r[0],
                "schedule_id": r[1],
                "job_id": r[2],
                "account_id": r[3],
                "region": r[4],
                "event_type": r[5],
                "severity": r[6],
                "status": r[7],
                "http_status": r[8],
                "summary": r[9],
                "recorded_at": r[10],
            }
            for r in rows
        ]


_default_store = None
_store_lock = threading.Lock()


def get_execution_store() -> ExecutionStore:
    global _default_store
    with _store_lock:
        if _default_store is None:
            legacy = Path(os.getenv("ACA_LEGACY_EXECUTION_LOG", str(BACKEND_DIR / "execution_log.json")))
            _default_store = ExecutionStore(data_directory(), legacy)
    return _default_store


def prepare_chroma_storage(target=None, legacy=None, data_dir=None) -> Path:
    """Copy legacy Chroma storage before opening it; never overwrite active data.

    Run during startup with old instances stopped. Backups remain untouched by
    Chroma. Staging + rename prevents a failed copy from becoming active storage.
    """
    target = Path(target) if target is not None else chroma_directory()
    legacy = Path(legacy) if legacy is not None else Path(
        os.getenv("ACA_LEGACY_CHROMA_PATH", str(BACKEND_DIR.parent / "chroma_db"))
    )
    data_dir = Path(data_dir) if data_dir is not None else data_directory()
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with FileLock(str(data_dir / "chroma-migration.lock"), timeout=60):
        if target.resolve() == legacy.resolve() or not legacy.is_dir() or not any(legacy.iterdir()):
            target.mkdir(parents=True, exist_ok=True)
            return target
        if target.exists() and any(target.iterdir()):
            # An explicitly populated destination is authoritative. The old
            # source remains intact; never merge separate vector databases.
            return target
        backups = data_dir / "backups"
        backups.mkdir(exist_ok=True, mode=0o700)
        backup = Path(tempfile.mkdtemp(prefix="chroma-", dir=backups))
        os.chmod(backup, 0o700)
        shutil.copytree(legacy, backup / "chroma_db")
        target.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".chroma-migration-", dir=target.parent))
        try:
            shutil.copytree(backup / "chroma_db", staging, dirs_exist_ok=True)
            if target.exists():
                target.rmdir()  # Only an empty directory can be replaced.
            staging.rename(target)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
    return target
