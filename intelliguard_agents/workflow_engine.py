from __future__ import annotations

import asyncio
from typing import Iterable

from intelliguard_agents.models import (
    ApprovalGateResult,
    ArchitectureResult,
    AssessmentResponse,
    AutoRemediationResult,
    CVEWatcherResult,
    ComplianceResult,
    CostGuardrailResult,
    Finding,
    OptimizationResult,
    OptimizationSuggestion,
    PostureMetrics,
    PRContext,
    RiskAssessment,
    ScanResult,
    TestResult,
)
from services.prompt_registry import PromptRegistry
from tools.tool_facade import CostToolFacade, SecurityToolFacade


class ScanAgent:
    def __init__(self, tools: SecurityToolFacade, prompts: PromptRegistry) -> None:
        self.tools = tools
        self.prompts = prompts

    async def run(self, context: PRContext) -> ScanResult:
        await asyncio.sleep(0.01)
        findings: list[Finding] = []

        findings.extend(self.tools.secret_scan(context.changed_files))
        findings.extend(self.tools.semgrep_scan(context.changed_files))

        # Keep prompt linkage visible in output for traceability.
        prompt_preview = self.prompts.preview("scan_prompt")
        if prompt_preview and findings:
            findings[0].message = f"{findings[0].message} | PromptRef: scan_prompt"

        return ScanResult(findings=findings)


class ComplianceGuardianAgent:
    def __init__(self, prompts: PromptRegistry) -> None:
        self.prompts = prompts

    async def run(self, context: PRContext) -> ComplianceResult:
        await asyncio.sleep(0.01)
        pii_files = [f for f in context.changed_files if any(tag in f.lower() for tag in ["user", "profile", "customer", "identity"])]
        violations: list[Finding] = []
        if pii_files:
            violations.append(
                Finding(
                    type="compliance",
                    severity="high",
                    file=pii_files[0],
                    message="Potential personal data processing change requires policy review",
                    fix_hint="Confirm encryption-at-rest and update GDPR/SOC2 control evidence",
                    auto_fixable=False,
                )
            )

        prompt_preview = self.prompts.preview("approval_prompt")
        if prompt_preview and violations:
            violations[0].message = f"{violations[0].message} | PromptRef: approval_prompt"
        return ComplianceResult(violations=violations)


class OptimizationAgent:
    def __init__(self, prompts: PromptRegistry) -> None:
        self.prompts = prompts

    async def run(self, context: PRContext) -> OptimizationResult:
        await asyncio.sleep(0.01)
        suggestions = [
            OptimizationSuggestion(
                category="performance",
                message="Review database access patterns for N+1 queries in changed code paths",
                impact="Potential 20-40% response time improvement",
            ),
            OptimizationSuggestion(
                category="reliability",
                message="Apply retry with exponential backoff for external API calls",
                impact="Reduced transient failure incidents",
            ),
        ]
        if self.prompts.preview("optimization_prompt"):
            suggestions.append(
                OptimizationSuggestion(
                    category="maintainability",
                    message="Optimization prompt loaded for consistent recommendation style",
                    impact="Standardized reviewer guidance",
                )
            )
        return OptimizationResult(suggestions=suggestions)


class UnitTestAgent:
    async def run(self, context: PRContext) -> TestResult:
        await asyncio.sleep(0.01)
        changed_code_files = [f for f in context.changed_files if f.endswith((".py", ".ts", ".js", ".java", ".cs"))]
        generated = max(0, min(12, len(changed_code_files) * 2))
        coverage_after = max(65, 84 - len(changed_code_files))
        return TestResult(coverage_before=84, coverage_after=coverage_after, generated_tests=generated)


class ArchitectureReviewAgent:
    async def run(self, context: PRContext) -> ArchitectureResult:
        await asyncio.sleep(0.01)
        violations: list[str] = []
        if any("sync" in f.lower() for f in context.changed_files):
            violations.append("Possible synchronous integration detected where async pattern is preferred")
        if any("api" in f.lower() for f in context.changed_files):
            violations.append("Validate OpenAPI/contract documentation for changed API surfaces")
        return ArchitectureResult(violations=violations)


class CVEWatcherAgent:
    async def run(self, context: PRContext) -> CVEWatcherResult:
        await asyncio.sleep(0.01)
        tracked_dependencies = 1 if any("requirements.txt" in f or "package.json" in f for f in context.changed_files) else 0
        newly_discovered = 1 if tracked_dependencies else 0
        return CVEWatcherResult(tracked_dependencies=tracked_dependencies, newly_discovered_cves=newly_discovered)


class AutoRemediationAgent:
    async def run(self, scan: ScanResult, cve: CVEWatcherResult) -> AutoRemediationResult:
        await asyncio.sleep(0.01)
        fixes: list[str] = []
        prs: list[str] = []

        if cve.newly_discovered_cves:
            fixes.append("Prepare dependency upgrade patch for newly discovered vulnerable dependency")
            prs.append("auto-fix/dependency-upgrade")

        for finding in scan.findings:
            if finding.auto_fixable:
                fixes.append(f"Auto-fix candidate for {finding.file}: {finding.message}")
                prs.append(f"auto-fix/{finding.type}-{finding.file.replace('/', '-')}")

        return AutoRemediationResult(proposed_fixes=fixes, fix_prs_created=prs)


class RiskScorerAgent:
    def __init__(self, test_min_coverage: int) -> None:
        self.test_min_coverage = test_min_coverage

    def run(
        self,
        scan: ScanResult,
        compliance: ComplianceResult,
        tests: TestResult,
        architecture: ArchitectureResult,
        cve: CVEWatcherResult,
    ) -> RiskAssessment:
        security_points = sum(self._severity_points(item.severity) for item in scan.findings)
        compliance_points = sum(self._severity_points(item.severity) for item in compliance.violations)

        test_points = 20 if tests.coverage_after < 60 else 10 if tests.coverage_after < self.test_min_coverage else 0
        architecture_points = min(15, len(architecture.violations) * 5)
        cve_points = 10 if cve.newly_discovered_cves > 0 else 0

        score = min(145, security_points + compliance_points + test_points + architecture_points + cve_points)

        if any(f.severity == "critical" for f in scan.findings):
            risk_level = "critical"
            recommendation = "block"
        elif score > 100:
            risk_level = "critical"
            recommendation = "block"
        elif score > 50:
            risk_level = "high"
            recommendation = "needs-review"
        elif score > 20:
            risk_level = "medium"
            recommendation = "needs-review"
        else:
            risk_level = "low"
            recommendation = "approve"

        rationale = [
            f"Security points: {security_points}",
            f"Compliance points: {compliance_points}",
            f"Coverage after changes: {tests.coverage_after}%",
            f"Architecture observations: {len(architecture.violations)}",
            f"New CVE alerts: {cve.newly_discovered_cves}",
        ]

        return RiskAssessment(score=score, risk_level=risk_level, recommendation=recommendation, rationale=rationale)

    @staticmethod
    def _severity_points(severity: str) -> int:
        return {"critical": 40, "high": 20, "medium": 5, "low": 1}.get(severity, 0)


class CostGuardrailAgent:
    def __init__(self, tools: CostToolFacade) -> None:
        self.tools = tools

    def run(self, context: PRContext, threshold_usd: float = 1000.0) -> CostGuardrailResult:
        iac_files = [f for f in context.changed_files if f.endswith((".tf", ".bicep", ".json"))]
        if not iac_files:
            return CostGuardrailResult(checked=False, estimated_monthly_delta_usd=0.0, threshold_usd=threshold_usd, blocked=False)

        estimated_delta = self.tools.estimate_iac_delta(context.changed_files)
        blocked = estimated_delta > threshold_usd
        return CostGuardrailResult(
            checked=True,
            estimated_monthly_delta_usd=estimated_delta,
            threshold_usd=threshold_usd,
            blocked=blocked,
        )


class ApprovalGateAgent:
    def run(self, risk: RiskAssessment, cost: CostGuardrailResult) -> ApprovalGateResult:
        approvers: list[str] = []

        if risk.risk_level == "low" and not cost.blocked:
            return ApprovalGateResult(required_approvers=[], approval_required=False, deployment_ready=True)

        approvers.extend(["security-team", "qa-team"])
        if risk.risk_level in {"high", "critical"}:
            approvers.append("architecture-team")
        if cost.blocked:
            approvers.append("finops-team")

        return ApprovalGateResult(
            required_approvers=sorted(set(approvers)),
            approval_required=True,
            deployment_ready=False,
        )


class PostureDashboardAgent:
    def run(self, scan: ScanResult, compliance: ComplianceResult, tests: TestResult) -> PostureMetrics:
        all_findings = [*scan.findings, *compliance.violations]
        return PostureMetrics(
            total_findings=len(all_findings),
            critical_findings=sum(1 for f in all_findings if f.severity == "critical"),
            high_findings=sum(1 for f in all_findings if f.severity == "high"),
            compliance_violations=len(compliance.violations),
            generated_test_count=tests.generated_tests,
        )


class IntelliGuardWorkflow:
    def __init__(
        self,
        prompts: PromptRegistry,
        security_tools: SecurityToolFacade,
        cost_tools: CostToolFacade,
        test_min_coverage: int = 75,
        iac_cost_threshold_usd: float = 1000.0,
    ) -> None:
        self.iac_cost_threshold_usd = iac_cost_threshold_usd

        self.scan_agent = ScanAgent(security_tools, prompts)
        self.compliance_agent = ComplianceGuardianAgent(prompts)
        self.optimization_agent = OptimizationAgent(prompts)
        self.test_agent = UnitTestAgent()
        self.architecture_agent = ArchitectureReviewAgent()
        self.cve_agent = CVEWatcherAgent()
        self.auto_fix_agent = AutoRemediationAgent()
        self.risk_agent = RiskScorerAgent(test_min_coverage)
        self.cost_agent = CostGuardrailAgent(cost_tools)
        self.approval_agent = ApprovalGateAgent()
        self.posture_agent = PostureDashboardAgent()

    async def assess(self, context: PRContext) -> AssessmentResponse:
        # Fan-out for primary analysis
        scan, compliance, optimization, tests, architecture, cve = await asyncio.gather(
            self.scan_agent.run(context),
            self.compliance_agent.run(context),
            self.optimization_agent.run(context),
            self.test_agent.run(context),
            self.architecture_agent.run(context),
            self.cve_agent.run(context),
        )

        # Auto-remediation consumes scan/CVE outputs
        auto_fix = await self.auto_fix_agent.run(scan, cve)

        # Fan-in + governance chain
        risk = self.risk_agent.run(scan, compliance, tests, architecture, cve)
        cost = self.cost_agent.run(context, threshold_usd=self.iac_cost_threshold_usd)
        approval = self.approval_agent.run(risk, cost)
        posture = self.posture_agent.run(scan, compliance, tests)

        return AssessmentResponse(
            timestamp=AssessmentResponse.now_iso(),
            context=context,
            scan=scan,
            compliance=compliance,
            optimization=optimization,
            tests=tests,
            architecture=architecture,
            cve_watcher=cve,
            auto_remediation=auto_fix,
            risk=risk,
            cost_guardrail=cost,
            approval=approval,
            posture=posture,
        )


def detect_changed_files(changed_files: Iterable[str] | None) -> list[str]:
    if not changed_files:
        return []
    return [file.strip() for file in changed_files if file and file.strip()]
