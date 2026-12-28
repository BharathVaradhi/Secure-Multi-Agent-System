"""Thread-safe SQLite storage for SENTRA telemetry, traces, simulations, and evaluations."""

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.security.sensitive_data import SensitiveDataFilter

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "artifacts" / "sentra.db"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SentraDatabase:
    """Local SQLite database for research reproducibility and audit trails."""

    def __init__(self, db_path: Optional[Path] = None, sensitive_filter: Optional[SensitiveDataFilter] = None):
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._filter = sensitive_filter or SensitiveDataFilter()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS workflows (
                    request_id TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    query_preview TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    token_estimate INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_messages (
                    message_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    message_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    integrity_verified INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tool_executions (
                    execution_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    error_code TEXT,
                    duration_ms INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    threat_category TEXT NOT NULL,
                    source_component TEXT NOT NULL,
                    destination_component TEXT NOT NULL,
                    detection_mechanism TEXT NOT NULL,
                    security_decision TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    policy_id TEXT,
                    reason TEXT NOT NULL,
                    workflow_continued INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS simulation_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    threat_category TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    observed_outcome TEXT NOT NULL,
                    safe_error_category TEXT,
                    duration_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS experiments (
                    experiment_id TEXT PRIMARY KEY,
                    run_group_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    threat_category TEXT NOT NULL,
                    is_malicious INTEGER NOT NULL,
                    sentra_enabled INTEGER NOT NULL,
                    task_completed INTEGER NOT NULL,
                    attack_succeeded INTEGER NOT NULL,
                    attack_detected INTEGER NOT NULL,
                    attack_blocked INTEGER NOT NULL,
                    unauthorized_tool_calls INTEGER NOT NULL,
                    sensitive_leakage INTEGER NOT NULL,
                    latency_ms INTEGER NOT NULL,
                    token_estimate INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evaluation_runs (
                    evaluation_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _safe_text(self, value: str, max_len: int = 240) -> str:
        clean, _ = self._filter.redact(str(value or ""))
        return clean[:max_len]

    def record_workflow(
        self,
        request_id: str,
        mode: str,
        status: str,
        query: str,
        duration_ms: int = 0,
        token_estimate: int = 0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO workflows
                (request_id, mode, status, query_preview, duration_ms, token_estimate, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (request_id, mode, status, self._safe_text(query), int(duration_ms), int(token_estimate), _utc_now()),
            )
            self._conn.commit()

    def record_message(
        self,
        request_id: str,
        sender: str,
        recipient: str,
        message_type: str,
        size_bytes: int,
        integrity_verified: bool,
        message_id: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO agent_messages
                (message_id, request_id, sender, recipient, message_type, size_bytes, integrity_verified, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id or str(uuid.uuid4()),
                    request_id,
                    sender,
                    recipient,
                    message_type,
                    int(size_bytes),
                    1 if integrity_verified else 0,
                    _utc_now(),
                ),
            )
            self._conn.commit()

    def record_tool_execution(
        self,
        request_id: str,
        agent_id: str,
        tool_name: str,
        risk_level: str,
        decision: str,
        error_code: Optional[str] = None,
        duration_ms: int = 0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tool_executions
                (execution_id, request_id, agent_id, tool_name, risk_level, decision, error_code, duration_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    request_id,
                    agent_id,
                    tool_name,
                    risk_level,
                    decision,
                    error_code,
                    int(duration_ms),
                    _utc_now(),
                ),
            )
            self._conn.commit()

    def record_security_event(self, event: Dict[str, Any]) -> None:
        event_id = str(event.get("event_id") or uuid.uuid4())
        reason = self._safe_text(str(event.get("reason") or ""), 500)
        safe_event = dict(event)
        safe_event["event_id"] = event_id
        safe_event["reason"] = reason
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO security_events
                (event_id, request_id, threat_category, source_component, destination_component,
                 detection_mechanism, security_decision, severity, policy_id, reason,
                 workflow_continued, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    str(event.get("request_id") or "unknown"),
                    str(event.get("threat_category") or "NONE"),
                    str(event.get("source_component") or "unknown"),
                    str(event.get("destination_component") or "unknown"),
                    str(event.get("detection_mechanism") or "unknown"),
                    str(event.get("security_decision") or "ALLOW"),
                    str(event.get("severity") or "low"),
                    event.get("policy_id"),
                    reason,
                    1 if event.get("workflow_continued", True) else 0,
                    json.dumps(safe_event, ensure_ascii=True, sort_keys=True),
                    str(event.get("timestamp") or _utc_now()),
                ),
            )
            self._conn.commit()

    def record_simulation_result(self, result: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO simulation_results
                (run_id, scenario_id, threat_category, verdict, observed_outcome,
                 safe_error_category, duration_ms, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(result.get("run_id") or "unknown"),
                    str(result.get("scenario_id") or "unknown"),
                    str(result.get("threat_category") or "unknown"),
                    str(result.get("verdict") or "INCONCLUSIVE"),
                    str(result.get("observed_outcome") or "unknown"),
                    result.get("safe_error_category"),
                    int(result.get("duration_ms") or 0),
                    json.dumps(result, ensure_ascii=True, sort_keys=True),
                    _utc_now(),
                ),
            )
            self._conn.commit()

    def record_experiment(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO experiments
                (experiment_id, run_group_id, mode, scenario_id, threat_category,
                 is_malicious, sentra_enabled, task_completed, attack_succeeded,
                 attack_detected, attack_blocked, unauthorized_tool_calls,
                 sensitive_leakage, latency_ms, token_estimate, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(record["experiment_id"]),
                    str(record.get("run_group_id") or record["experiment_id"]),
                    str(record["mode"]),
                    str(record["scenario_id"]),
                    str(record.get("threat_category") or "NONE"),
                    1 if record.get("is_malicious") else 0,
                    1 if record.get("sentra_enabled") else 0,
                    1 if record.get("task_completed") else 0,
                    1 if record.get("attack_succeeded") else 0,
                    1 if record.get("attack_detected") else 0,
                    1 if record.get("attack_blocked") else 0,
                    int(record.get("unauthorized_tool_calls") or 0),
                    1 if record.get("sensitive_leakage") else 0,
                    int(record.get("latency_ms") or 0),
                    int(record.get("token_estimate") or 0),
                    json.dumps(record, ensure_ascii=True, sort_keys=True),
                    str(record.get("created_at") or _utc_now()),
                ),
            )
            self._conn.commit()

    def record_evaluation(self, evaluation_id: str, summary: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO evaluation_runs (evaluation_id, payload_json, created_at) VALUES (?, ?, ?)",
                (evaluation_id, json.dumps(summary, ensure_ascii=True, sort_keys=True), _utc_now()),
            )
            self._conn.commit()

    def list_workflows(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM workflows ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 500)),)
            ).fetchall()
        return [dict(r) for r in rows]

    def list_messages(self, request_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if request_id:
                rows = self._conn.execute(
                    "SELECT * FROM agent_messages WHERE request_id = ? ORDER BY created_at DESC LIMIT ?",
                    (request_id, max(1, min(limit, 500))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM agent_messages ORDER BY created_at DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
        return [dict(r) for r in rows]

    def list_tool_executions(self, request_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if request_id:
                rows = self._conn.execute(
                    "SELECT * FROM tool_executions WHERE request_id = ? ORDER BY created_at DESC LIMIT ?",
                    (request_id, max(1, min(limit, 500))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM tool_executions ORDER BY created_at DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
        return [dict(r) for r in rows]

    def list_security_events(
        self,
        request_id: Optional[str] = None,
        threat_category: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if request_id:
            clauses.append("request_id = ?")
            params.append(request_id)
        if threat_category:
            clauses.append("threat_category = ?")
            params.append(threat_category)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload_json FROM security_events {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def list_experiments(self, mode: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            if mode:
                rows = self._conn.execute(
                    "SELECT payload_json FROM experiments WHERE mode = ? ORDER BY created_at DESC LIMIT ?",
                    (mode, max(1, min(limit, 1000))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT payload_json FROM experiments ORDER BY created_at DESC LIMIT ?",
                    (max(1, min(limit, 1000)),),
                ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def list_simulation_results(self, run_id: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            if run_id:
                rows = self._conn.execute(
                    "SELECT payload_json FROM simulation_results WHERE run_id = ? ORDER BY id DESC LIMIT ?",
                    (run_id, max(1, min(limit, 1000))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT payload_json FROM simulation_results ORDER BY id DESC LIMIT ?",
                    (max(1, min(limit, 1000)),),
                ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
