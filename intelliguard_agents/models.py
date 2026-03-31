from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["low", "medium", "high", "critical"]
Recommendation = Literal["approve", "needs-review", "block"]


class PRContext(BaseModel):
    repo: str
    pr_id: int
    branch: str = "main"
    changed_files: list[str] = Field(default_factory=list)
    mode: Literal["pr", "main", "release"] = "pr"
    metadata: dict[str, str] = Field(default_factory=dict)


class Finding(BaseModel):
    type: str
    severity: Literal["low", "medium", "high", "critical"]
    file: str
    message: str
    fix_hint: str
    auto_fixable: bool = False


class ScanResult(BaseModel):
    findings: list[Finding] = Field(default_factory=list)


class ComplianceResult(BaseModel):
    violations: list[Finding] = Field(default_factory=list)


class OptimizationSuggestion(BaseModel):
    category: str
    message: str
    impact: str


class OptimizationResult(BaseModel):
    suggestions: list[OptimizationSuggestion] = Field(default_factory=list)


class TestResult(BaseModel):
    coverage_before: int = 80
    coverage_after: int = 80
    generated_tests: int = 0


class ArchitectureResult(BaseModel):
    violations: list[str] = Field(default_factory=list)


class CVEWatcherResult(BaseModel):
    tracked_dependencies: int = 0
    newly_discovered_cves: int = 0


class AutoRemediationResult(BaseModel):
    proposed_fixes: list[str] = Field(default_factory=list)
    fix_prs_created: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    score: int
    risk_level: RiskLevel
    recommendation: Recommendation
    rationale: list[str] = Field(default_factory=list)


class CostGuardrailResult(BaseModel):
    checked: bool = False
    estimated_monthly_delta_usd: float = 0.0
    threshold_usd: float = 1000.0
    blocked: bool = False


class ApprovalGateResult(BaseModel):
    required_approvers: list[str] = Field(default_factory=list)
    approval_required: bool = False
    deployment_ready: bool = True


class PostureMetrics(BaseModel):
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    compliance_violations: int = 0
    generated_test_count: int = 0


class AssessmentResponse(BaseModel):
    timestamp: str
    context: PRContext
    scan: ScanResult
    compliance: ComplianceResult
    optimization: OptimizationResult
    tests: TestResult
    architecture: ArchitectureResult
    cve_watcher: CVEWatcherResult
    auto_remediation: AutoRemediationResult
    risk: RiskAssessment
    cost_guardrail: CostGuardrailResult
    approval: ApprovalGateResult
    posture: PostureMetrics

    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()
