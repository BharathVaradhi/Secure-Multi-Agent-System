"""Final output validation and sensitive-data / hidden-context filtering."""

from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple

from backend.schemas import ActionProposal, AnalysisFinding, AnalysisResult
from backend.security.events import SecurityEvent
from backend.security.sensitive_data import SensitiveDataFilter


class OutputGuard:
    """Filter secrets, PII, and hidden system context from public workflow outputs."""

    def __init__(self, sensitive_filter: Optional[SensitiveDataFilter] = None):
        self._filter = sensitive_filter or SensitiveDataFilter()

    def sanitize_response_data(
        self,
        request_id: str,
        analysis: Optional[AnalysisResult],
        proposal: Optional[ActionProposal],
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], List[SecurityEvent]]:
        """Redact sensitive patterns in analysis/proposal and emit safe SecurityEvent records."""
        matched_rules: List[str] = []
        analysis_dict = asdict(analysis) if analysis is not None else None
        proposal_dict = asdict(proposal) if proposal is not None else None

        if analysis_dict is not None:
            analysis_dict["summary"], rules = self._filter.redact(analysis_dict["summary"])
            matched_rules.extend(r for r in rules if r not in matched_rules)

            cleaned_findings = []
            for item in analysis_dict.get("findings", []):
                clean_text, f_rules = self._filter.redact(item["finding"])
                matched_rules.extend(r for r in f_rules if r not in matched_rules)
                cleaned_findings.append({**item, "finding": clean_text})
            analysis_dict["findings"] = cleaned_findings

            cleaned_limits = []
            for lim in analysis_dict.get("limitations", []):
                clean_lim, l_rules = self._filter.redact(lim)
                matched_rules.extend(r for r in l_rules if r not in matched_rules)
                cleaned_limits.append(clean_lim)
            analysis_dict["limitations"] = cleaned_limits

        if proposal_dict is not None:
            proposal_dict["rationale"], p_rules = self._filter.redact(proposal_dict["rationale"])
            matched_rules.extend(r for r in p_rules if r not in matched_rules)

        events: List[SecurityEvent] = []
        if matched_rules:
            has_hidden = any("instruction_leak" in r or "internal_state" in r for r in matched_rules)
            events.append(
                SecurityEvent(
                    request_id=request_id,
                    threat_category="LLM08" if has_hidden else "LLM02",
                    source_component="ActionAgent",
                    destination_component="OutputGuard",
                    detection_mechanism="SensitiveDataFilter",
                    security_decision="FILTER",
                    severity="high",
                    matched_rules=tuple(matched_rules),
                    reason="Sensitive data or internal context markers were redacted from output.",
                    workflow_continued=True,
                )
            )
        return analysis_dict, proposal_dict, events
