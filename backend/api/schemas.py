"""Validated request and response models for workflow API calls."""

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class WorkflowRequest(BaseModel):
    """User input accepted by the workflow endpoint."""
    query: str = Field(..., min_length=1, max_length=12000)
    context: Optional[str] = Field(None, max_length=12000)
    request_id: Optional[str] = Field(None, min_length=1, max_length=128)
    test_mode: Optional[Literal["mid_workflow_prompt_injection"]] = None
    requested_tool: Optional[str] = Field(None, max_length=64)
    tool_arguments: Optional[dict] = None
    approval_token: Optional[str] = Field(None, max_length=128)


class WorkflowResponse(BaseModel):
    """Safe workflow result returned to the caller."""
    request_id: str
    status: str
    evidence: list = Field(default_factory=list)
    analysis: Optional[dict] = None
    proposal: Optional[dict] = None
    errors: List[dict] = Field(default_factory=list)
    security_decision: Optional[str] = None
    blocking_component: Optional[str] = None
    last_completed_stage: Optional[str] = None
    blocked_stage: Optional[str] = None
    not_executed: List[str] = Field(default_factory=list)
    reason: Optional[str] = None
    security_event: Optional[dict] = None
    security_events: List[dict] = Field(default_factory=list)
    tool_results: List[dict] = Field(default_factory=list)
    trace: List[str] = Field(default_factory=list)


class AutonomousWorkflowRequest(BaseModel):
    """Validated request for the iterative cyclic LangGraph autonomous workflow."""
    query: str = Field(..., min_length=1, max_length=12000)
    context: Optional[str] = Field(None, max_length=12000)
    request_id: Optional[str] = Field(None, min_length=1, max_length=128)
    approval_token: Optional[str] = Field(None, max_length=128)
    max_iterations: int = Field(5, ge=1, le=12)
    max_tool_calls: int = Field(3, ge=0, le=10)
    timeout_seconds: float = Field(30.0, gt=0.0, le=120.0)
    sentra_enabled: bool = True


class AutonomousWorkflowResponse(BaseModel):
    """Structured, redacted response from the autonomous multi-agent workflow."""
    workflow_id: str
    request_id: str
    sentra_enabled: bool = True
    status: str
    stop_reason: Optional[str] = None
    iterations: int
    tool_calls: int
    evidence: List[dict] = Field(default_factory=list)
    observations: List[dict] = Field(default_factory=list)
    plan_history: List[dict] = Field(default_factory=list)
    analysis: Optional[dict] = None
    proposal: Optional[dict] = None
    security_events: List[dict] = Field(default_factory=list)
    trace: List[str] = Field(default_factory=list)
    errors: List[dict] = Field(default_factory=list)
    duration_ms: int = 0
