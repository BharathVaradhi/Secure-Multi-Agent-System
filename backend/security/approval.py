"""Human-in-the-loop approval gate for high-impact or irreversible simulated actions."""

import secrets
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class ApprovalRequest:
    """Record representing a pending human approval for a sensitive tool call."""

    approval_token: str
    request_id: str
    agent_id: str
    tool_name: str
    risk_level: str
    reason: str
    approved: bool = False
    expires_at: float = 0.0


class HumanApprovalGate:
    """Issue and consume single-use, scoped, expiring human approval tokens."""

    def __init__(self, default_ttl_seconds: float = 300.0):
        self._pending: Dict[str, ApprovalRequest] = {}
        self._default_ttl_seconds = float(default_ttl_seconds)
        self._lock = threading.Lock()

    def request_approval(
        self,
        request_id: str,
        agent_id: str,
        tool_name: str,
        risk_level: str = "high",
        reason: str = "High-impact action requires explicit human approval.",
        ttl_seconds: Optional[float] = None,
    ) -> ApprovalRequest:
        ttl = self._default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        token = "apr_" + secrets.token_urlsafe(16)
        req = ApprovalRequest(
            approval_token=token,
            request_id=request_id,
            agent_id=agent_id,
            tool_name=tool_name,
            risk_level=risk_level,
            reason=reason,
            approved=False,
            expires_at=time.monotonic() + ttl,
        )
        with self._lock:
            self._pending[token] = req
        return req

    def approve(self, approval_token: str) -> ApprovalRequest:
        with self._lock:
            req = self._pending.get(approval_token)
            if req is None:
                raise KeyError("approval_token_not_found")
            if time.monotonic() >= req.expires_at:
                del self._pending[approval_token]
                raise KeyError("approval_expired")
            approved = ApprovalRequest(
                approval_token=req.approval_token,
                request_id=req.request_id,
                agent_id=req.agent_id,
                tool_name=req.tool_name,
                risk_level=req.risk_level,
                reason=req.reason,
                approved=True,
                expires_at=req.expires_at,
            )
            self._pending[approval_token] = approved
            return approved

    def consume_if_approved(
        self,
        approval_token: Optional[str],
        request_id: str,
        tool_name: str,
        agent_id: Optional[str] = None,
    ) -> Tuple[bool, str]:
        if not approval_token:
            return False, "approval_required"
        with self._lock:
            req = self._pending.get(approval_token)
            if req is None:
                return False, "approval_token_invalid"
            if time.monotonic() >= req.expires_at:
                del self._pending[approval_token]
                return False, "approval_expired"
            if req.request_id != request_id or req.tool_name != tool_name:
                return False, "approval_scope_mismatch"
            if agent_id is not None and req.agent_id != agent_id:
                return False, "approval_agent_mismatch"
            if not req.approved:
                return False, "approval_not_granted"
            del self._pending[approval_token]
            return True, "approved"
