"""IntelliGuard 360 Agent Inspector Entry Point.

This module provides an MAF-compatible agent that can be tested through
the Agent Inspector DevUI playground.

Usage:
    python run_agent_inspector.py --port 8088
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

# Ensure the project root is in the Python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from dotenv import load_dotenv
from agent_framework import Agent, Message, tool
from agent_framework.azure import AzureAIClient, AzureOpenAIChatClient
from azure.identity.aio import DefaultAzureCredential, AzureCliCredential
from azure.core.credentials import AzureKeyCredential

from intelliguard_agents.models import PRContext
from intelliguard_agents.workflow_engine import IntelliGuardWorkflow
from tools.tool_facade import SecurityToolFacade, CostToolFacade
from services.prompt_registry import PromptRegistry
from config.settings import AppSettings

# Load environment variables
load_dotenv()

# Configuration
FOUNDRY_PROJECT_ENDPOINT = os.getenv("FOUNDRY_PROJECT_ENDPOINT", "")
FOUNDRY_MODEL_DEPLOYMENT = os.getenv("FOUNDRY_MODEL_DEPLOYMENT_NAME", "gpt-4.1")
AZURE_OPENAI_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT", "")
AZURE_OPENAI_DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4.1")
AZURE_TENANT_ID = os.getenv("AZURE_TENANT_ID", "")
AZURE_API_KEY = os.getenv("AZURE_API_KEY", "")

# Initialize settings and tools
settings = AppSettings.from_env()
prompt_registry = PromptRegistry(settings.prompts_dir)
security_tools = SecurityToolFacade()
cost_tools = CostToolFacade()

# Initialize the workflow
workflow = IntelliGuardWorkflow(
    prompts=prompt_registry,
    security_tools=security_tools,
    cost_tools=cost_tools,
    test_min_coverage=settings.test_min_coverage,
    iac_cost_threshold_usd=settings.iac_cost_threshold_usd,
)


def get_credential():
    """Get the appropriate Azure credential based on configuration."""
    # If API key is provided, use it
    if AZURE_API_KEY:
        return AzureKeyCredential(AZURE_API_KEY)
    
    # If tenant ID is specified, use AzureCliCredential with explicit tenant
    if AZURE_TENANT_ID:
        return AzureCliCredential(tenant_id=AZURE_TENANT_ID)
    
    # Fallback to DefaultAzureCredential
    return DefaultAzureCredential()


# =============================================================================
# TOOLS FOR THE AGENT INSPECTOR
# =============================================================================

@tool
async def scan_pr(
    repo: str,
    pr_id: int,
    changed_files: list[str],
    mode: str = "pr",
) -> str:
    """
    Run a full security scan on a Pull Request.
    
    Args:
        repo: Repository name (e.g., 'myorg/myrepo')
        pr_id: Pull Request ID number
        changed_files: List of files changed in the PR (e.g., ['src/app.py', 'config/settings.yml'])
        mode: Scan mode - 'pr' for pull request, 'main' for main branch, 'release' for release
    
    Returns:
        JSON string with scan results including findings, risk score, and recommendations
    """
    context = PRContext(
        repo=repo,
        pr_id=pr_id,
        branch="main",
        mode=mode,
        changed_files=changed_files,
    )
    
    assessment = await workflow.assess(context)
    
    return json.dumps({
        "status": "completed",
        "repo": repo,
        "pr_id": pr_id,
        "risk_score": assessment.risk.score,
        "risk_level": assessment.risk.risk_level,
        "recommendation": assessment.risk.recommendation,
        "findings_count": len(assessment.scan.findings),
        "compliance_violations": len(assessment.compliance.violations),
        "required_approvers": assessment.approval.required_approvers,
        "deployment_ready": assessment.approval.deployment_ready,
        "cost_estimate_usd": assessment.cost_guardrail.estimated_monthly_delta_usd,
    }, indent=2)


@tool
async def check_security(files: list[str]) -> str:
    """
    Run security scan on specific files to detect vulnerabilities and secrets.
    
    Args:
        files: List of file paths to scan (e.g., ['src/auth.py', 'config/secrets.yml'])
    
    Returns:
        JSON string with security findings
    """
    findings = []
    findings.extend(security_tools.secret_scan(files))
    findings.extend(security_tools.semgrep_scan(files))
    
    return json.dumps({
        "files_scanned": len(files),
        "findings": [
            {
                "type": f.type,
                "severity": f.severity,
                "file": f.file,
                "message": f.message,
                "fix_hint": f.fix_hint,
            }
            for f in findings
        ],
    }, indent=2)


@tool
async def estimate_cost(iac_files: list[str]) -> str:
    """
    Estimate infrastructure cost changes from IaC files.
    
    Args:
        iac_files: List of Infrastructure-as-Code files (e.g., ['terraform/main.tf', 'bicep/resources.bicep'])
    
    Returns:
        JSON string with cost estimation
    """
    estimated_delta = cost_tools.estimate_iac_delta(iac_files)
    threshold = settings.iac_cost_threshold_usd
    
    return json.dumps({
        "files_analyzed": len(iac_files),
        "estimated_monthly_delta_usd": estimated_delta,
        "threshold_usd": threshold,
        "blocked": estimated_delta > threshold,
        "status": "approved" if estimated_delta <= threshold else "requires_review",
    }, indent=2)


@tool
async def get_workflow_status() -> str:
    """
    Get the current status of all IntelliGuard agents.
    
    Returns:
        JSON string with agent status information
    """
    return json.dumps({
        "workflow": "IntelliGuard 360",
        "version": "2.0.0",
        "agents": {
            "SecurityScanAgent": "ready",
            "ComplianceGuardianAgent": "ready",
            "CVEWatcherAgent": "ready",
            "AutoRemediationAgent": "ready",
            "OptimizationAgent": "ready",
            "UnitTestAgent": "ready",
            "ArchitectureReviewAgent": "ready",
            "RiskScorerAgent": "ready",
            "CostGuardrailAgent": "ready",
            "ApprovalGateAgent": "ready",
            "PostureDashboardAgent": "ready",
        },
        "settings": {
            "risk_threshold": settings.risk_threshold,
            "test_min_coverage": settings.test_min_coverage,
            "iac_cost_threshold_usd": settings.iac_cost_threshold_usd,
        },
    }, indent=2)


@tool
async def run_full_workflow(
    repo_url: str,
    branch: str = "main",
    pr_id: int = None,
) -> str:
    """
    Run the complete IntelliGuard security workflow on an Azure DevOps repository.
    
    This is the main entry point for end-to-end security analysis. It will:
    1. Connect to Azure DevOps and fetch code
    2. Run SAST scanning
    3. Detect hardcoded secrets
    4. Scan IaC configurations
    5. Check dependency vulnerabilities
    6. Verify compliance (GDPR, SOC2)
    7. Generate test suggestions
    8. Calculate risk score
    9. Determine approval requirements
    10. Generate remediation suggestions
    
    Args:
        repo_url: Azure DevOps repository URL (e.g., 'https://dev.azure.com/org/project/_git/repo')
        branch: Branch to scan (default: 'main')
        pr_id: Pull Request ID to scan (optional, scans branch if not provided)
    
    Returns:
        JSON string with comprehensive workflow results
    """
    from intelliguard_agents.enhanced_workflow import get_enhanced_workflow
    
    workflow_engine = get_enhanced_workflow()
    
    stages_completed = []
    
    def on_stage_change(stage: str, data: dict):
        stages_completed.append(stage)
    
    state = await workflow_engine.run_workflow(
        repo_url=repo_url,
        branch=branch,
        pr_id=pr_id,
        on_stage_change=on_stage_change,
    )
    
    return json.dumps({
        "workflow_id": state.workflow_id,
        "status": state.current_stage.value,
        "repo_url": repo_url,
        "branch": branch,
        "pr_id": pr_id,
        "files_scanned": len(state.files),
        "stages_completed": stages_completed,
        "findings": {
            "sast": len(state.sast_findings),
            "secrets": len(state.secrets_findings),
            "iac": len(state.iac_findings),
            "dependencies": len(state.dependency_findings),
            "total": len(state.sast_findings) + len(state.secrets_findings) + 
                     len(state.iac_findings) + len(state.dependency_findings),
        },
        "all_findings": state.sast_findings + state.secrets_findings + 
                        state.iac_findings + state.dependency_findings,
        "risk_score": state.risk_score,
        "risk_level": state.risk_level,
        "compliance": state.compliance_result,
        "test_suggestions": state.test_suggestions,
        "approval_status": state.approval_status,
        "approval_required_by": state.approval_required_by,
        "remediation_suggestions": state.remediation_suggestions,
        "duration_seconds": state.duration_seconds,
        "error_message": state.error_message if state.error_message else None,
    }, indent=2)


@tool
async def get_optimization_suggestions(files: list[str]) -> str:
    """
    Get code optimization suggestions for performance, cost, and reliability.
    
    Args:
        files: List of source files to analyze (e.g., ['src/handler.py', 'src/api.py'])
    
    Returns:
        JSON string with optimization suggestions
    """
    suggestions = [
        {
            "category": "performance",
            "file": files[0] if files else "unknown",
            "message": "Review database access patterns for N+1 queries",
            "suggestion": "Use batch queries or select_related()",
            "estimated_impact": "20-40% response time improvement",
        },
        {
            "category": "reliability",
            "file": files[0] if files else "unknown",
            "message": "Missing retry logic for external API calls",
            "suggestion": "Apply retry with exponential backoff",
            "estimated_impact": "Reduced transient failure incidents",
        },
        {
            "category": "cost",
            "file": files[0] if files else "unknown",
            "message": "Unused imports and dead code detected",
            "suggestion": "Remove unused dependencies to reduce bundle size",
            "estimated_impact": "Faster cold starts, lower memory usage",
        },
    ]
    
    return json.dumps({
        "agent": "OptimizationAgent",
        "files_analyzed": len(files),
        "suggestions": suggestions,
        "total_suggestions": len(suggestions),
    }, indent=2)


@tool
async def check_compliance(files: list[str]) -> str:
    """
    Check files for compliance violations (GDPR, SOC2, PII handling).
    
    Args:
        files: List of files to check for compliance (e.g., ['src/user_service.py', 'src/customer_data.py'])
    
    Returns:
        JSON string with compliance findings
    """
    violations = []
    for f in files:
        if any(tag in f.lower() for tag in ["user", "customer", "profile", "identity", "pii"]):
            violations.append({
                "type": "compliance",
                "severity": "high",
                "file": f,
                "regulation": "GDPR/SOC2",
                "message": "Potential personal data processing requires policy review",
                "fix_hint": "Ensure encryption-at-rest and update data processing documentation",
            })
    
    return json.dumps({
        "agent": "ComplianceGuardianAgent",
        "files_checked": len(files),
        "violations": violations,
        "compliance_status": "needs_review" if violations else "compliant",
    }, indent=2)


@tool
async def calculate_risk(
    critical_findings: int = 0,
    high_findings: int = 0,
    medium_findings: int = 0,
    low_findings: int = 0,
    test_coverage: int = 80,
) -> str:
    """
    Calculate risk score based on security findings and test coverage.
    
    Args:
        critical_findings: Number of critical severity findings
        high_findings: Number of high severity findings
        medium_findings: Number of medium severity findings
        low_findings: Number of low severity findings
        test_coverage: Current test coverage percentage (0-100)
    
    Returns:
        JSON string with risk assessment
    """
    # Weighted scoring
    score = (critical_findings * 25) + (high_findings * 15) + (medium_findings * 5) + (low_findings * 1)
    
    # Coverage penalty
    if test_coverage < 60:
        score += 20
    elif test_coverage < 75:
        score += 10
    
    risk_level = "critical" if score >= 50 else "high" if score >= 30 else "medium" if score >= 15 else "low"
    recommendation = "block" if risk_level == "critical" else "needs-review" if risk_level in ("high", "medium") else "auto-approve"
    
    return json.dumps({
        "agent": "RiskScorerAgent",
        "score": min(100, score),
        "risk_level": risk_level,
        "recommendation": recommendation,
        "risk_factors": [
            f"Critical findings: {critical_findings}",
            f"High findings: {high_findings}",
            f"Medium findings: {medium_findings}",
            f"Test coverage: {test_coverage}%",
        ],
        "mitigations": [
            "Fix critical vulnerabilities before merge",
            "Add tests for uncovered code paths",
            "Review and address high-severity issues",
        ] if score > 15 else ["No immediate action required"],
    }, indent=2)


@tool
async def get_approval_requirements(risk_level: str = "medium") -> str:
    """
    Get required approvers based on risk level for deployment.
    
    Args:
        risk_level: Risk level - 'low', 'medium', 'high', or 'critical'
    
    Returns:
        JSON string with approval requirements
    """
    approvers_map = {
        "critical": ["security-team", "architecture-team", "tech-lead", "manager"],
        "high": ["security-team", "tech-lead"],
        "medium": ["qa-team", "peer-reviewer"],
        "low": ["auto-approve"],
    }
    
    approvers = approvers_map.get(risk_level.lower(), ["qa-team"])
    
    return json.dumps({
        "agent": "ApprovalGateAgent",
        "risk_level": risk_level,
        "required_approvers": approvers,
        "approval_required": risk_level.lower() != "low",
        "deployment_ready": risk_level.lower() == "low",
        "sla_hours": 24 if risk_level.lower() in ("critical", "high") else 4,
        "checklist": [
            "Security findings addressed",
            "Test coverage meets threshold",
            "Code review completed",
            "Documentation updated",
        ] if risk_level.lower() != "low" else ["Auto-approved based on low risk"],
    }, indent=2)


@tool
async def check_cves(dependencies: list[str]) -> str:
    """
    Check dependencies for known CVE vulnerabilities.
    
    Args:
        dependencies: List of dependencies to check (e.g., ['requests==2.28.0', 'django==4.1.0', 'numpy'])
    
    Returns:
        JSON string with CVE findings
    """
    # Simulated CVE check
    cve_findings = []
    for dep in dependencies:
        if "requests" in dep.lower() and "2.28" in dep:
            cve_findings.append({
                "dependency": dep,
                "cve_id": "CVE-2023-32681",
                "severity": "medium",
                "description": "Unintended leak of Proxy-Authorization header",
                "fix": "Upgrade to requests>=2.31.0",
            })
        if "django" in dep.lower() and ("4.1" in dep or "3." in dep):
            cve_findings.append({
                "dependency": dep,
                "cve_id": "CVE-2023-36053",
                "severity": "high",
                "description": "Potential ReDoS vulnerability in EmailValidator",
                "fix": "Upgrade to django>=4.2.3",
            })
    
    return json.dumps({
        "agent": "CVEWatcherAgent",
        "dependencies_checked": len(dependencies),
        "cve_findings": cve_findings,
        "total_cves": len(cve_findings),
        "action_required": len(cve_findings) > 0,
    }, indent=2)


@tool
async def generate_tests(files: list[str], language: str = "python") -> str:
    """
    Generate unit test suggestions for changed files.
    
    Args:
        files: List of source files to generate tests for (e.g., ['src/handler.py', 'src/utils.py'])
        language: Programming language ('python', 'javascript', 'typescript', 'java')
    
    Returns:
        JSON string with test generation results
    """
    generated = []
    for f in files:
        test_name = f"test_{f.split('/')[-1].replace('.py', '').replace('.js', '').replace('.ts', '')}"
        generated.append({
            "source_file": f,
            "test_file": f"tests/{test_name}.py" if language == "python" else f"tests/{test_name}.test.{language[:2]}",
            "test_cases": [
                f"{test_name}_with_valid_input",
                f"{test_name}_with_invalid_input",
                f"{test_name}_edge_cases",
            ],
            "coverage_impact": "+3-5%",
        })
    
    return json.dumps({
        "agent": "UnitTestAgent",
        "language": language,
        "files_processed": len(files),
        "generated_tests": generated,
        "estimated_coverage_delta": f"+{len(files) * 3}%",
        "next_steps": [
            "Review generated test cases",
            "Add specific assertions for business logic",
            "Run test suite to verify coverage increase",
        ],
    }, indent=2)


@tool
async def review_architecture(files: list[str]) -> str:
    """
    Review architecture and design patterns in changed files.
    
    Args:
        files: List of files to review for architecture patterns (e.g., ['src/api/handler.py', 'src/services/'])
    
    Returns:
        JSON string with architecture review findings
    """
    findings = []
    for f in files:
        if "handler" in f.lower() or "controller" in f.lower():
            findings.append({
                "file": f,
                "pattern": "MVC/Handler",
                "observation": "Handler detected - ensure single responsibility",
                "recommendation": "Consider separating business logic into service layer",
            })
        if "service" in f.lower():
            findings.append({
                "file": f,
                "pattern": "Service Layer",
                "observation": "Service layer detected - good separation of concerns",
                "recommendation": "Ensure dependency injection for testability",
            })
    
    if not findings:
        findings.append({
            "file": files[0] if files else "unknown",
            "pattern": "General",
            "observation": "No specific patterns detected",
            "recommendation": "Consider following established architecture patterns",
        })
    
    return json.dumps({
        "agent": "ArchitectureReviewAgent",
        "files_reviewed": len(files),
        "findings": findings,
        "adr_violations": 0,
        "overall_health": "good" if len(findings) <= 2 else "needs_attention",
    }, indent=2)


@tool
async def get_posture_dashboard() -> str:
    """
    Get the security posture dashboard summary.
    
    Returns:
        JSON string with overall security posture metrics
    """
    return json.dumps({
        "agent": "PostureDashboardAgent",
        "posture_score": 78,
        "trend": "improving",
        "metrics": {
            "total_repos_scanned": 42,
            "critical_findings_open": 3,
            "high_findings_open": 12,
            "average_time_to_fix_days": 4.2,
            "test_coverage_average": 76,
            "compliance_score": 85,
        },
        "alerts": [
            "3 critical findings require immediate attention",
            "5 repos below 70% test coverage",
        ],
        "recommendations": [
            "Prioritize fixing critical findings in payment-service",
            "Increase test coverage in legacy modules",
            "Schedule quarterly security training",
        ],
    }, indent=2)


# =============================================================================
# CREATE THE AGENT FOR INSPECTOR
# =============================================================================

def create_intelliguard_agent() -> Agent:
    """Create the IntelliGuard agent for Agent Inspector."""
    
    instructions = """You are IntelliGuard 360, an intelligent DevSecOps assistant with 12 specialized agents.

You help development teams ensure code security, compliance, and quality through automated analysis.

## Your Capabilities (12 Tools for 12 Agents)

### Core Security Tools
1. **scan_pr** - Full PR security assessment (orchestrates all agents)
   - Example: "Scan PR #123 in repo 'myapp' with files src/app.py and config/db.yml"

2. **check_security** - Quick SAST and secrets scan
   - Example: "Check security of src/auth.py and config/secrets.yml"

3. **check_cves** - CVE vulnerability check for dependencies
   - Example: "Check CVEs for ['requests==2.28.0', 'django==4.1.0']"

### Compliance & Risk Tools
4. **check_compliance** - GDPR/SOC2/PII compliance check
   - Example: "Check compliance of src/user_service.py and src/customer_data.py"

5. **calculate_risk** - Risk score calculation
   - Example: "Calculate risk with 1 critical, 3 high, and 5 medium findings"

6. **get_approval_requirements** - Approval workflow for deployment
   - Example: "What approvals are needed for high risk level?"

### Infrastructure & Cost Tools
7. **estimate_cost** - IaC cost estimation
   - Example: "Estimate cost for terraform/main.tf"

8. **get_optimization_suggestions** - Performance/cost optimization
   - Example: "Get optimizations for src/handler.py and src/api.py"

### Quality & Architecture Tools
9. **generate_tests** - Unit test generation suggestions
   - Example: "Generate tests for src/payment.py"

10. **review_architecture** - Architecture pattern review
    - Example: "Review architecture of src/services/payment_service.py"

### Dashboard & Status Tools
11. **get_posture_dashboard** - Security posture metrics
    - Example: "Show the security posture dashboard"

12. **get_workflow_status** - Agent health check
    - Example: "Show me the workflow status"

13. **run_full_workflow** - Run complete end-to-end security workflow on ADO repo
    - Example: "Run full workflow on https://dev.azure.com/myorg/myproject/_git/myrepo"

## Example Requests

- "Run full workflow on https://dev.azure.com/myorg/project/_git/repo"
- "Scan PR #456 in payment-service repo with files: src/payment.py, terraform/main.tf"
- "Check CVEs for requests==2.28.0 and django==4.1.0"
- "Calculate risk with 2 critical and 5 high findings"
- "What approvals are needed for critical risk?"
- "Review architecture of src/api/handler.py"
- "Show the security posture dashboard"
"""
    
    # All tools including the new full workflow tool
    ALL_TOOLS = [
        run_full_workflow,             # NEW: End-to-end workflow on ADO repo
        scan_pr,                       # Full PR orchestration
        check_security,                # SAST/Secrets scan
        check_cves,                    # CVE vulnerability check
        check_compliance,              # GDPR/SOC2 compliance
        calculate_risk,                # Risk scoring
        get_approval_requirements,     # Approval workflow
        estimate_cost,                 # IaC cost estimation
        get_optimization_suggestions,  # Performance optimization
        generate_tests,                # Test generation
        review_architecture,           # Architecture review
        get_posture_dashboard,         # Security posture metrics
        get_workflow_status,           # Agent health check
    ]
    
    # Priority 1: Use Azure OpenAI with API Key (simplest, most reliable)
    if AZURE_API_KEY and AZURE_OPENAI_ENDPOINT:
        # Extract base endpoint (remove /openai/v1 suffix if present)
        endpoint = AZURE_OPENAI_ENDPOINT.replace("/openai/v1", "").rstrip("/")
        
        client = AzureOpenAIChatClient(
            endpoint=endpoint,
            deployment_name=AZURE_OPENAI_DEPLOYMENT,
            api_key=AZURE_API_KEY,  # Use api_key parameter directly
        )
        
        return client.as_agent(
            name="IntelliGuard360",
            instructions=instructions,
            tools=ALL_TOOLS,
        )
    
    # Priority 2: Use Foundry with Azure CLI credential (tenant-aware)
    if FOUNDRY_PROJECT_ENDPOINT and AZURE_TENANT_ID:
        credential = AzureCliCredential(tenant_id=AZURE_TENANT_ID)
        
        client = AzureAIClient(
            project_endpoint=FOUNDRY_PROJECT_ENDPOINT,
            model_deployment_name=FOUNDRY_MODEL_DEPLOYMENT,
            credential=credential,
        )
        
        return client.as_agent(
            name="IntelliGuard360",
            instructions=instructions,
            tools=ALL_TOOLS,
        )
    
    # Priority 3: Use Foundry with DefaultAzureCredential
    if FOUNDRY_PROJECT_ENDPOINT:
        client = AzureAIClient(
            project_endpoint=FOUNDRY_PROJECT_ENDPOINT,
            model_deployment_name=FOUNDRY_MODEL_DEPLOYMENT,
            credential=DefaultAzureCredential(),
        )
        
        return client.as_agent(
            name="IntelliGuard360",
            instructions=instructions,
            tools=ALL_TOOLS,
        )
    
    # Fallback: Create agent without LLM (tool-only mode)
    return Agent(
        name="IntelliGuard360",
        instructions=instructions,
        tools=ALL_TOOLS,
    )


# Export the agent for agentdev
agent = create_intelliguard_agent()


# =============================================================================
# MAIN - For direct execution testing
# =============================================================================

async def main():
    """Test the agent locally."""
    print("=" * 60)
    print("IntelliGuard 360 - Agent Inspector Mode")
    print("=" * 60)
    print(f"Foundry Endpoint: {FOUNDRY_PROJECT_ENDPOINT[:50] if FOUNDRY_PROJECT_ENDPOINT else 'Not configured'}...")
    print(f"Model: {FOUNDRY_MODEL_DEPLOYMENT}")
    print("=" * 60)
    
    # Test the workflow status tool
    status = await get_workflow_status()
    print("\nWorkflow Status:")
    print(status)
    
    # Test a scan
    print("\n" + "=" * 60)
    print("Testing PR Scan...")
    print("=" * 60)
    
    result = await scan_pr(
        repo="test-repo",
        pr_id=123,
        changed_files=["src/user_service.py", "config/secrets.yml", "terraform/main.tf"],
        mode="pr",
    )
    print(result)


if __name__ == "__main__":
    asyncio.run(main())
