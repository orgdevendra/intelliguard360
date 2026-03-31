"""IntelliGuard 360 MAF Workflow Engine.

Microsoft Agent Framework (MAF) integration for Agent Inspector DevUI visualization.
This module wraps the existing workflow agents as MAF Executors for tracing and debugging.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

from dotenv import load_dotenv
from agent_framework import (
    Executor,
    Message,
    WorkflowBuilder,
    WorkflowContext,
    handler,
    executor,
)
from agent_framework.azure import AzureAIClient
from azure.identity.aio import DefaultAzureCredential

from intelliguard_agents.models import (
    AssessmentResponse,
    PRContext,
    Finding,
    ScanResult,
    ComplianceResult,
    RiskAssessment,
    CostGuardrailResult,
    ApprovalGateResult,
    PostureMetrics,
)
from tools.tool_facade import SecurityToolFacade, CostToolFacade

# Load environment variables
load_dotenv()

# Azure Foundry Configuration
FOUNDRY_PROJECT_ENDPOINT = os.getenv("FOUNDRY_PROJECT_ENDPOINT", "")
FOUNDRY_MODEL_DEPLOYMENT = os.getenv("FOUNDRY_MODEL_DEPLOYMENT_NAME", "gpt-4.1")


def get_azure_client() -> AzureAIClient:
    """Create a new AzureAIClient instance for MAF agents."""
    return AzureAIClient(
        project_endpoint=FOUNDRY_PROJECT_ENDPOINT,
        model_deployment_name=FOUNDRY_MODEL_DEPLOYMENT,
        credential=DefaultAzureCredential(),
    )


# =============================================================================
# MAF EXECUTOR NODES - Wrapping IntelliGuard agents for Agent Inspector
# =============================================================================

class SecurityScanExecutor(Executor):
    """MAF Executor for security scanning (SAST + Secrets detection)."""
    
    def __init__(self, tools: SecurityToolFacade, id: str = "SecurityScanAgent") -> None:
        self.tools = tools
        super().__init__(id=id)
    
    @handler
    async def scan(self, context: PRContext, ctx: WorkflowContext[dict[str, Any]]) -> None:
        """Run security scans on changed files."""
        await asyncio.sleep(0.01)  # Simulate async operation
        
        findings: list[Finding] = []
        findings.extend(self.tools.secret_scan(context.changed_files))
        findings.extend(self.tools.semgrep_scan(context.changed_files))
        
        result = {
            "agent": "SecurityScanAgent",
            "context": context,
            "scan": ScanResult(findings=findings),
        }
        await ctx.send_message(result)


class ComplianceExecutor(Executor):
    """MAF Executor for compliance checking (GDPR, SOC2, PII)."""
    
    def __init__(self, id: str = "ComplianceGuardianAgent") -> None:
        super().__init__(id=id)
    
    @handler
    async def check_compliance(self, data: dict[str, Any], ctx: WorkflowContext[dict[str, Any]]) -> None:
        """Check compliance violations in changed files."""
        await asyncio.sleep(0.01)
        
        context: PRContext = data["context"]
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
        
        data["compliance"] = ComplianceResult(violations=violations)
        data["agent"] = "ComplianceGuardianAgent"
        await ctx.send_message(data)


class RiskScorerExecutor(Executor):
    """MAF Executor for risk assessment and scoring."""
    
    def __init__(self, id: str = "RiskScorerAgent") -> None:
        super().__init__(id=id)
    
    @handler
    async def score_risk(self, data: dict[str, Any], ctx: WorkflowContext[dict[str, Any]]) -> None:
        """Calculate risk score based on findings."""
        await asyncio.sleep(0.01)
        
        scan: ScanResult = data.get("scan", ScanResult(findings=[]))
        compliance: ComplianceResult = data.get("compliance", ComplianceResult(violations=[]))
        
        # Weighted scoring
        security_weight = 40
        compliance_weight = 25
        
        security_points = sum(5 if f.severity == "critical" else 3 if f.severity == "high" else 1 for f in scan.findings)
        compliance_points = sum(10 for v in compliance.violations if v.severity == "high")
        
        score = min(100, security_points * security_weight // 10 + compliance_points * compliance_weight // 10)
        
        risk_level = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 30 else "low"
        recommendation = "block" if risk_level in ("critical", "high") else "needs-review" if risk_level == "medium" else "auto-approve"
        
        data["risk"] = RiskAssessment(
            score=score,
            risk_level=risk_level,
            recommendation=recommendation,
            rationale=[
                f"Security points: {security_points}",
                f"Compliance points: {compliance_points}",
                f"Total score: {score}",
            ],
        )
        data["agent"] = "RiskScorerAgent"
        await ctx.send_message(data)


class CostGuardrailExecutor(Executor):
    """MAF Executor for IaC cost estimation."""
    
    def __init__(self, tools: CostToolFacade, threshold_usd: float = 1000.0, id: str = "CostGuardrailAgent") -> None:
        self.tools = tools
        self.threshold_usd = threshold_usd
        super().__init__(id=id)
    
    @handler
    async def estimate_cost(self, data: dict[str, Any], ctx: WorkflowContext[dict[str, Any]]) -> None:
        """Estimate infrastructure cost delta."""
        await asyncio.sleep(0.01)
        
        context: PRContext = data["context"]
        estimated_delta = self.tools.estimate_iac_delta(context.changed_files)
        
        data["cost_guardrail"] = CostGuardrailResult(
            checked=True,
            estimated_monthly_delta_usd=estimated_delta,
            threshold_usd=self.threshold_usd,
            blocked=estimated_delta > self.threshold_usd,
        )
        data["agent"] = "CostGuardrailAgent"
        await ctx.send_message(data)


class ApprovalGateExecutor(Executor):
    """MAF Executor for approval gate decisions."""
    
    def __init__(self, id: str = "ApprovalGateAgent") -> None:
        super().__init__(id=id)
    
    @handler
    async def decide_approval(self, data: dict[str, Any], ctx: WorkflowContext[dict[str, Any], dict[str, Any]]) -> None:
        """Determine required approvers based on risk."""
        await asyncio.sleep(0.01)
        
        risk: RiskAssessment = data.get("risk", RiskAssessment(score=0, risk_level="low", recommendation="auto-approve", rationale=[]))
        cost: CostGuardrailResult = data.get("cost_guardrail", CostGuardrailResult(checked=False, estimated_monthly_delta_usd=0, threshold_usd=1000, blocked=False))
        
        approvers: list[str] = []
        if risk.risk_level in ("critical", "high"):
            approvers.extend(["security-team", "tech-lead"])
        if risk.risk_level == "medium":
            approvers.append("qa-team")
        if cost.blocked:
            approvers.append("finance-team")
        
        data["approval"] = ApprovalGateResult(
            required_approvers=approvers or ["auto"],
            approval_required=bool(approvers),
            deployment_ready=not approvers and not cost.blocked,
        )
        data["agent"] = "ApprovalGateAgent"
        
        # Yield final output
        await ctx.yield_output(data)


# =============================================================================
# MAF WORKFLOW BUILDER
# =============================================================================

class IntelliGuardMAFWorkflow:
    """MAF-based workflow for Agent Inspector visualization."""
    
    def __init__(
        self,
        security_tools: SecurityToolFacade | None = None,
        cost_tools: CostToolFacade | None = None,
        iac_cost_threshold_usd: float = 1000.0,
    ) -> None:
        self.security_tools = security_tools or SecurityToolFacade()
        self.cost_tools = cost_tools or CostToolFacade()
        self.iac_cost_threshold_usd = iac_cost_threshold_usd
        
        # Create MAF Executors
        self.security_scan = SecurityScanExecutor(tools=self.security_tools)
        self.compliance = ComplianceExecutor()
        self.risk_scorer = RiskScorerExecutor()
        self.cost_guardrail = CostGuardrailExecutor(tools=self.cost_tools, threshold_usd=iac_cost_threshold_usd)
        self.approval_gate = ApprovalGateExecutor()
        
        # Build the workflow graph
        # SecurityScan -> Compliance -> RiskScorer -> CostGuardrail -> ApprovalGate
        self.workflow = (
            WorkflowBuilder(start_executor=self.security_scan)
            .add_edge(self.security_scan, self.compliance)
            .add_edge(self.compliance, self.risk_scorer)
            .add_edge(self.risk_scorer, self.cost_guardrail)
            .add_edge(self.cost_guardrail, self.approval_gate)
            .build()
        )
    
    async def assess(self, context: PRContext) -> dict[str, Any]:
        """Run the full assessment workflow with MAF tracing."""
        events = await self.workflow.run(context)
        outputs = events.get_outputs()
        
        if outputs:
            return outputs[0]
        return {"error": "No output from workflow"}
    
    async def assess_streaming(self, context: PRContext):
        """Run assessment with streaming for real-time Agent Inspector updates."""
        async for event in self.workflow.run(context, stream=True):
            yield event


# =============================================================================
# STANDALONE TEST
# =============================================================================

async def main():
    """Test the MAF workflow locally."""
    workflow = IntelliGuardMAFWorkflow()
    
    context = PRContext(
        repo="test-repo",
        pr_id=123,
        branch="main",
        mode="pr",
        changed_files=["src/user_service.py", "terraform/main.tf", "config/secrets.yml"],
    )
    
    print("Running IntelliGuard MAF Workflow...")
    print("=" * 60)
    
    async for event in workflow.assess_streaming(context):
        if event.type == "output":
            print(f"[{event.type}] Agent output received")
        elif hasattr(event, "data") and isinstance(event.data, dict):
            agent = event.data.get("agent", "Unknown")
            print(f"[{event.type}] {agent} completed")
    
    print("=" * 60)
    print("Workflow complete!")


if __name__ == "__main__":
    asyncio.run(main())
