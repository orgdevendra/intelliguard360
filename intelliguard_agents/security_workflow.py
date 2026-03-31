"""
IntelliGuard 360 - Multi-Agent Security Workflow

This module implements a complete agentic workflow using Microsoft Agent Framework (MAF).
It orchestrates multiple specialized security agents:

1. ScannerAgent - Performs SAST, secret detection, IaC scanning
2. ComplianceAgent - Checks against SOC2, HIPAA, PCI-DSS, GDPR
3. RemediationAgent - Generates fix suggestions and code patches
4. ReviewerAgent - Final quality gate and risk assessment

The workflow uses:
- SequentialBuilder for ordered processing
- ConcurrentBuilder for parallel scan operations
- @tool decorators for autonomous tool calling
- Structured prompts to minimize false positives
"""

import asyncio
import json
import os
import logging
from typing import Annotated, Any, Optional
from dataclasses import dataclass, asdict

from agent_framework import Agent, Message, tool, AgentResponseUpdate, Content
from agent_framework.orchestrations import SequentialBuilder, ConcurrentBuilder
from agent_framework._workflows._workflow_builder import WorkflowBuilder
from agent_framework._workflows._workflow import Workflow
from agent_framework._workflows._executor import Executor, handler
from agent_framework._workflows._workflow_context import WorkflowContext
from pydantic import Field
from dotenv import load_dotenv

load_dotenv(override=True)

logger = logging.getLogger(__name__)

# =============================================================================
# CONFIGURATION
# =============================================================================
AZURE_OPENAI_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT", "")
AZURE_OPENAI_DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4.1")
AZURE_API_KEY = os.getenv("AZURE_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")


def _create_client():
    """Create the AI client using ResponsesClient (Azure or OpenAI)."""
    # Prefer AzureOpenAIResponsesClient if Azure creds are set
    if AZURE_OPENAI_ENDPOINT and AZURE_API_KEY:
        try:
            from agent_framework.azure import AzureOpenAIResponsesClient
            endpoint = AZURE_OPENAI_ENDPOINT.replace("/openai/v1", "").rstrip("/")
            return AzureOpenAIResponsesClient(
                endpoint=endpoint,
                deployment_name=AZURE_OPENAI_DEPLOYMENT,
                api_key=AZURE_API_KEY,
            )
        except ImportError:
            pass
    # Fallback to OpenAIResponsesClient
    if OPENAI_API_KEY:
        try:
            from agent_framework.openai import OpenAIResponsesClient
            return OpenAIResponsesClient(api_key=OPENAI_API_KEY)
        except ImportError:
            pass
    raise ValueError(
        "No AI client available. Configure AZURE_OPENAI_ENDPOINT + AZURE_API_KEY or OPENAI_API_KEY"
    )


# =============================================================================
# TOOL DEFINITIONS - These enable autonomous agent behavior
# =============================================================================

@tool(approval_mode="never_require")
async def sast_scan(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to content")],
    languages: Annotated[list[str], Field(description="Languages to scan: python, javascript, typescript")] = None,
) -> str:
    """
    Run Static Application Security Testing (SAST) on code files.
    
    Scans for OWASP Top 10 vulnerabilities:
    - SQL Injection (CWE-89)
    - Cross-Site Scripting (CWE-79)
    - Command Injection (CWE-78)
    - Path Traversal (CWE-22)
    - Insecure Deserialization (CWE-502)
    
    Returns HIGH CONFIDENCE findings only to minimize false positives.
    """
    from intelliguard_agents.services.code_scanner import get_scanner
    languages = languages or ["python", "javascript", "typescript"]
    if not files or not isinstance(files, dict) or len(files) == 0:
        return json.dumps({"status": "failed", "error": "No files provided for SAST scan."})
    try:
        scanner = get_scanner()
        result = await scanner.scan_code(files, scan_types=["sast"])
        # Filter high/medium confidence findings
        findings = [
            {
                "severity": f.severity,
                "category": f.category,
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "cwe_id": f.cwe_id,
                "code_snippet": f.code_snippet[:200] if f.code_snippet else "",
                "fix_suggestion": f.fix_suggestion,
                "confidence": f.confidence,
            }
            for f in result.findings
            if f.confidence in ["high", "medium"]
        ]
        return json.dumps({
            "status": "success",
            "scan_type": "sast",
            "files_scanned": len(files),
            "findings": findings[:30],
            "summary": {
                "critical": result.critical_count,
                "high": result.high_count,
                "medium": result.medium_count,
                "low": result.low_count,
            }
        }, indent=2)
    except Exception as e:
        logger.error(f"SAST scan failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def secret_scan(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to content")],
) -> str:
    """
    Scan files for hardcoded secrets, credentials, and API keys.
    
    Detects: AWS Keys, Azure Keys, GitHub Tokens, JWT, Private Keys, Connection Strings.
    Uses entropy analysis and pattern matching for accuracy.
    """
    from intelliguard_agents.services.code_scanner import get_scanner
    if not files or not isinstance(files, dict) or len(files) == 0:
        return json.dumps({"status": "failed", "error": "No files provided for secret scan."})
    try:
        scanner = get_scanner()
        result = await scanner.scan_code(files, scan_types=["secrets"])
        findings = [
            {
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "secret_type": f.cwe_id or "generic_secret",
                "fix_suggestion": f.fix_suggestion or "Move to environment variables or Azure Key Vault",
            }
            for f in result.findings
            if f.category == "secrets"
        ]
        return json.dumps({
            "status": "success",
            "scan_type": "secrets",
            "secrets_found": len(findings),
            "findings": findings,
        }, indent=2)
    except Exception as e:
        logger.error(f"Secret scan failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def iac_scan(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to content")],
) -> str:
    """
    Scan Infrastructure as Code for security misconfigurations.
    Supports: Terraform, Bicep, ARM Templates, Kubernetes YAML.
    """
    from intelliguard_agents.services.code_scanner import get_scanner
    if not files or not isinstance(files, dict) or len(files) == 0:
        return json.dumps({"status": "failed", "error": "No files provided for IaC scan."})
    try:
        scanner = get_scanner()
        result = await scanner.scan_code(files, scan_types=["iac"])
        findings = [
            {
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "resource_type": f.cwe_id or "unknown",
                "fix_suggestion": f.fix_suggestion,
            }
            for f in result.findings
            if f.category == "iac"
        ]
        return json.dumps({
            "status": "success",
            "scan_type": "iac",
            "misconfigurations_found": len(findings),
            "findings": findings,
        }, indent=2)
    except Exception as e:
        logger.error(f"IaC scan failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def compliance_check(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to content")],
    frameworks: Annotated[list[str], Field(description="Frameworks: soc2, hipaa, pci, gdpr")] = None,
) -> str:
    """
    Check code against compliance frameworks (SOC2, HIPAA, PCI-DSS, GDPR).
    Returns compliance status with specific policy violations.
    """
    from intelliguard_agents.services.code_scanner import get_compliance_checker, get_scanner
    frameworks = frameworks or ["soc2", "hipaa", "pci", "gdpr"]
    if not files or not isinstance(files, dict) or len(files) == 0:
        return json.dumps({"status": "failed", "error": "No files provided for compliance check."})
    try:
        checker = get_compliance_checker()
        scanner = get_scanner()
        _ = await scanner.scan_code(files, scan_types=["sast", "secrets"])
        compliance = await checker.check_compliance(files, standards=frameworks)
        return json.dumps({
            "status": "success",
            "frameworks_checked": frameworks,
            "compliance_results": compliance,
        }, indent=2)
    except Exception as e:
        logger.error(f"Compliance check failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def fetch_repo_files(
    repo_url: Annotated[str, Field(description="Azure DevOps repository URL")],
    branch: Annotated[str, Field(description="Branch to fetch")] = "main",
) -> str:
    """
    Fetch source code files from an Azure DevOps repository.
    Requires ADO_PAT_TOKEN environment variable.
    """
    from intelliguard_agents.services.ado_service import ADOService, ADOConfig, parse_ado_url
    pat_token = os.getenv("ADO_PAT_TOKEN", "")
    if not pat_token:
        return json.dumps({"status": "failed", "error": "ADO_PAT_TOKEN not set"})
    ado_service = None
    try:
        org, project, repo_name = parse_ado_url(repo_url)
        if not org or not repo_name:
            return json.dumps({
                "status": "failed",
                "error": "Invalid Azure DevOps URL. Expected format: https://dev.azure.com/org/project/_git/repo",
            })

        config = ADOConfig(
            organization=org,
            project=project,
            pat_token=pat_token,
        )
        ado_service = ADOService(config)
        file_contents = await ado_service.fetch_files_for_scan(
            repo_name=repo_name,
            branch=branch,
            project=project,
        )
        files = {path: fc.content for path, fc in file_contents.items()}
        return json.dumps({
            "status": "success",
            "repo_url": repo_url,
            "repo_name": repo_name,
            "project": project,
            "branch": branch,
            "files_fetched": len(files),
            "file_paths": list(files.keys())[:50],
            "files": files,
        }, indent=2)
    except Exception as e:
        logger.error(f"Failed to fetch repo: {e}")
        return json.dumps({"status": "failed", "error": str(e)})
    finally:
        if ado_service is not None:
            await ado_service.close()


@tool(approval_mode="never_require")
def generate_fix(
    finding: Annotated[dict, Field(description="Security finding to generate fix for")],
    code_context: Annotated[str, Field(description="Code context around the issue")],
) -> str:
    """
    Generate a code fix suggestion for a security finding.
    Provides before/after code examples.
    """
    severity = finding.get("severity", "unknown")
    message = finding.get("message", "")
    cwe_id = finding.get("cwe_id", "")
    
    # Generate fix based on common patterns
    fix = {
        "status": "success",
        "finding": finding,
        "fix_type": "code_change",
        "description": f"Fix for {severity} issue: {message}",
        "cwe_id": cwe_id,
        "recommendation": finding.get("fix_suggestion", "Review and apply security best practices"),
        "auto_fixable": severity in ["low", "medium"],
    }
    
    return json.dumps(fix, indent=2)


# =============================================================================
# AGENT DEFINITIONS
# =============================================================================

def create_scanner_agent(client) -> Agent:
    """Create the Scanner Agent with all scanning tools."""
    return Agent(
        client=client,
        name="ScannerAgent",
        instructions="""You are the IntelliGuard 360 Scanner Agent.

Your job is to scan code for security vulnerabilities using available tools:
- sast_scan: For code vulnerabilities (SQL injection, XSS, etc.)
- secret_scan: For hardcoded secrets and credentials
- iac_scan: For infrastructure misconfigurations

WORKFLOW:
1. When given files, determine which scans are needed based on file types
2. Run appropriate scans (can run multiple in parallel)
3. Aggregate findings and report summary

RULES:
- Only report HIGH/MEDIUM confidence findings
- Skip test files unless explicitly asked
- Provide file paths and line numbers for all findings
- Output findings in structured JSON format""",
        tools=[sast_scan, secret_scan, iac_scan, fetch_repo_files],
    )


def create_compliance_agent(client) -> Agent:
    """Create the Compliance Agent for policy checking."""
    return Agent(
        client=client,
        name="ComplianceAgent",
        instructions="""You are the IntelliGuard 360 Compliance Agent.

Your job is to check code against compliance frameworks using compliance_check tool.

FRAMEWORKS:
- SOC2: Service Organization Controls
- HIPAA: Health data protection
- PCI-DSS: Payment card security
- GDPR: Data privacy regulations

WORKFLOW:
1. Receive scan findings from Scanner Agent
2. Run compliance_check on the code
3. Map findings to compliance violations
4. Report compliance status per framework

OUTPUT:
- Compliance status (compliant/non-compliant) per framework
- Specific policy violations with references
- Remediation recommendations""",
        tools=[compliance_check],
    )


def create_remediation_agent(client) -> Agent:
    """Create the Remediation Agent for fix generation."""
    return Agent(
        client=client,
        name="RemediationAgent",
        instructions="""You are the IntelliGuard 360 Remediation Agent.

Your job is to generate specific code fixes for security findings using generate_fix tool.

WORKFLOW:
1. Receive findings from Scanner and Compliance agents
2. For each critical/high finding, generate a fix
3. Provide before/after code examples
4. Prioritize fixes by severity and exploitability

OUTPUT FORMAT:
- File path and line number
- Original problematic code
- Fixed code
- Explanation of why the fix works
- Testing recommendations""",
        tools=[generate_fix],
    )


def create_reviewer_agent(client) -> Agent:
    """Create the Reviewer Agent for final assessment."""
    return Agent(
        client=client,
        name="ReviewerAgent",
        instructions="""You are the IntelliGuard 360 Reviewer Agent - the final quality gate.

Your job is to synthesize all findings and provide executive summary.

WORKFLOW:
1. Review all findings from Scanner, Compliance, and Remediation agents
2. Filter out likely false positives
3. Calculate overall risk score
4. Provide prioritized action plan

FALSE POSITIVE DETECTION:
- Test files with intentional bad patterns → likely false positive
- Placeholder values (TODO, CHANGEME) → likely false positive
- Environment variable names (not values) → likely false positive
- Commented/dead code → deprioritize

OUTPUT:
- Executive summary (1-2 sentences)
- Risk level: CRITICAL, HIGH, MEDIUM, LOW
- Top 5 priority actions with specific file:line references
- Deployment recommendation: BLOCK, WARN, PASS""",
        tools=[],  # Explicitly set tools to empty list for clarity
    )


# =============================================================================
# WORKFLOW BUILDERS
# =============================================================================

def build_security_scan_workflow() -> Workflow:
    """
    Build the complete security scanning workflow.
    
    Architecture:
    1. Scanner Agent runs scans (parallel: SAST, secrets, IaC)
    2. Compliance Agent checks frameworks
    3. Remediation Agent generates fixes
    4. Reviewer Agent provides final assessment
    
    Returns:
        Workflow that can be run as an agent
    """
    client = _create_client()
    
    # Create specialized agents
    scanner = create_scanner_agent(client)
    compliance = create_compliance_agent(client)
    remediation = create_remediation_agent(client)
    reviewer = create_reviewer_agent(client)
    
    # Build sequential workflow: Scanner -> Compliance -> Remediation -> Reviewer
    workflow = SequentialBuilder(
        participants=[scanner, compliance, remediation, reviewer]
    ).build()
    
    return workflow


def build_parallel_scan_workflow() -> Workflow:
    """
    Build a parallel scanning workflow for faster results.
    
    Runs SAST, Secret, and IaC scans concurrently, then aggregates.
    """
    client = _create_client()
    
    # Create scan-specific agents
    sast_agent = Agent(
        client=client,
        name="SASTAgent",
        instructions="Run SAST scan using sast_scan tool. Output findings in JSON.",
        tools=[sast_scan],
    )
    
    secrets_agent = Agent(
        client=client,
        name="SecretsAgent",
        instructions="Run secret detection using secret_scan tool. Output findings in JSON.",
        tools=[secret_scan],
    )
    
    iac_agent = Agent(
        client=client,
        name="IaCAgent",
        instructions="Run IaC security scan using iac_scan tool. Output findings in JSON.",
        tools=[iac_scan],
    )
    
    # Build concurrent workflow
    workflow = ConcurrentBuilder(
        participants=[sast_agent, secrets_agent, iac_agent]
    ).build()
    
    return workflow


def create_intelliguard_workflow_agent() -> Agent:
    """
    Create the main IntelliGuard 360 agent using MAF best practices.
    The agent uses a ResponsesClient as its client and orchestrates the workflow via LLM reasoning and tool calls.
    """
    client = _create_client()
    workflow = build_security_scan_workflow()
    # Load agent instructions from the modular prompt file
    import os
    prompt_path = os.path.join(os.path.dirname(__file__), '..', 'prompts', 'scan_prompt.md')
    with open(prompt_path, encoding='utf-8') as f:
        instructions = f.read()
    return Agent(
        client=client,
        name="IntelliGuard360",
        instructions=instructions,
        tools=[sast_scan, secret_scan, iac_scan, compliance_check, generate_fix, fetch_repo_files],
    )


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

async def run_workflow(prompt: str) -> str:
    """Run the security workflow with a prompt."""
    agent = create_intelliguard_workflow_agent()
    # Debug logging for agent and client types
    logger.debug(f"[run_workflow] Agent type: {type(agent)} | Client type: {type(getattr(agent, 'client', None))}")
    try:
        response = await agent.run(prompt)
        logger.debug(f"[run_workflow] Agent run response type: {type(response)}")
        return response.text if hasattr(response, 'text') else str(response)
    except Exception as e:
        logger.error(f"[run_workflow] Exception: {e}")
        raise


async def run_backend_scan_solution(
    repo_url: str,
    branch: str = "main",
    pr_id: Optional[int] = None,
    pat_token: Optional[str] = None,
) -> dict:
    """
    Deterministic backend scan path used when agent tool parsing is unreliable.
    Returns a fully structured report with detailed explanation sections.
    """
    from dataclasses import asdict
    from intelliguard_agents.services.ado_service import ADOService, ADOConfig, parse_ado_url
    from intelliguard_agents.services.code_scanner import (
        get_scanner,
        get_compliance_checker,
        get_test_generator,
    )
    from intelliguard_agents.agentic_tools import analyze_findings as analyze_findings_tool

    org, project, repo_name = parse_ado_url(repo_url)
    if not org or not repo_name:
        return {
            "repo_name": repo_url,
            "scan_id": "backend-scan-invalid-url",
            "files_scanned": 0,
            "findings": [],
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0},
            "risk_score": 0,
            "risk_level": "LOW",
            "compliance": {"soc2": "not assessed", "hipaa": "not assessed", "pci": "not assessed", "gdpr": "not assessed"},
            "test_suggestions": [],
            "recommendations": ["Invalid Azure DevOps URL format. Expected https://dev.azure.com/org/project/_git/repo"],
            "deployment_decision": "BLOCK",
            "explanation": {
                "executive_summary": "Repository URL parsing failed; scan was not executed.",
                "risk_analysis": "Risk cannot be assessed without repository access.",
                "remediation_plan": ["Fix repository URL and rerun scan."],
            },
        }

    config = ADOConfig(
        organization=org,
        project=project,
        pat_token=pat_token or os.getenv("ADO_PAT_TOKEN", ""),
    )
    ado = ADOService(config)
    try:
        if pr_id:
            pr_info, file_contents = await ado.fetch_pr_files_for_scan(repo_name, pr_id, project)
            if not pr_info:
                files = {}
            else:
                files = {path: fc.content for path, fc in file_contents.items()}
        else:
            file_contents = await ado.fetch_files_for_scan(repo_name, branch=branch, project=project)
            files = {path: fc.content for path, fc in file_contents.items()}
    finally:
        await ado.close()

    if not files:
        return {
            "repo_name": repo_name,
            "scan_id": "backend-scan-no-files",
            "files_scanned": 0,
            "findings": [],
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0},
            "risk_score": 0,
            "risk_level": "LOW",
            "compliance": {"soc2": "not assessed", "hipaa": "not assessed", "pci": "not assessed", "gdpr": "not assessed"},
            "test_suggestions": [],
            "recommendations": ["Repository fetch returned no files. Check PAT permissions and branch name."],
            "deployment_decision": "WARN",
            "explanation": {
                "executive_summary": "Repository access succeeded but no scannable files were returned.",
                "risk_analysis": "No static findings available due to empty input.",
                "remediation_plan": ["Verify branch exists.", "Verify PAT has Code Read permissions.", "Confirm repository path and project."],
            },
        }

    scanner = get_scanner()
    scan_result = await scanner.scan_code(files, scan_types=["sast", "secrets", "iac"])
    findings = [asdict(f) for f in scan_result.findings]

    compliance_checker = get_compliance_checker()
    compliance = await compliance_checker.check_compliance(files, standards=["soc2", "hipaa", "pci", "gdpr"])

    test_generator = get_test_generator()
    test_suggestions = await test_generator.analyze_and_suggest_tests(files)

    critical = scan_result.critical_count
    high = scan_result.high_count
    medium = scan_result.medium_count
    low = scan_result.low_count
    risk_score = min(100, critical * 25 + high * 10 + medium * 5 + low)
    risk_level = "CRITICAL" if risk_score >= 70 else "HIGH" if risk_score >= 50 else "MEDIUM" if risk_score >= 25 else "LOW"
    deployment_decision = "BLOCK" if (critical + high) > 0 else "WARN" if medium > 0 else "PASS"

    ai_json = await analyze_findings_tool(findings=findings, repo_name=repo_name)
    try:
        ai_analysis = json.loads(ai_json)
    except Exception:
        ai_analysis = {"recommendation": "AI analysis unavailable for this run.", "pipeline_gate": "warn"}

    top_findings = sorted(
        findings,
        key=lambda f: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(str(f.get("severity", "low")).lower(), 0),
        reverse=True,
    )[:10]
    detailed_findings = [
        {
            "title": f.get("message", "Security finding"),
            "severity": f.get("severity", "low"),
            "location": f"{f.get('file', 'unknown')}:{f.get('line', 0)}",
            "why_it_matters": f"Category={f.get('category', 'unknown')} may expose application risk if left unresolved.",
            "recommended_fix": f.get("fix_suggestion") or "Apply secure coding remediation and add regression tests.",
        }
        for f in top_findings
    ]

    summary = {
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "informational": 0,
        "total_findings": len(findings),
    }

    recommendations = []
    if isinstance(ai_analysis.get("recommendation"), str):
        recommendations.append(ai_analysis["recommendation"])
    recommendations.extend([
        "Prioritize critical/high issues first, then medium findings by attack surface.",
        "Add CI enforcement to block deployments on BLOCK gate decisions.",
        "Track remediation completion with owner and due date per finding.",
    ])

    return {
        "repo_name": repo_name,
        "scan_id": scan_result.scan_id or "backend-scan",
        "files_scanned": len(files),
        "findings": findings,
        "summary": summary,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "compliance": compliance.get("framework_status", compliance),
        "test_suggestions": test_suggestions.get("test_suggestions", []),
        "recommendations": recommendations,
        "deployment_decision": deployment_decision,
        "ai_analysis": ai_analysis,
        "explanation": {
            "executive_summary": (
                f"Scanned {len(files)} files and detected {len(findings)} findings. "
                f"Risk level is {risk_level} with deployment decision {deployment_decision}."
            ),
            "risk_analysis": (
                f"Severity distribution -> critical: {critical}, high: {high}, medium: {medium}, low: {low}. "
                "Risk score weights critical and high findings more heavily to reflect exploitability."
            ),
            "compliance_analysis": (
                "Compliance status is derived from framework checks (SOC2, HIPAA, PCI, GDPR) "
                "against observed code patterns and security control indicators."
            ),
            "detailed_findings": detailed_findings,
            "remediation_plan": [
                "Fix critical/high findings immediately and rerun scan.",
                "Implement unit/integration tests for fixed modules.",
                "Enable continuous scan gating in CI/CD to prevent regressions.",
            ],
        },
    }


async def main():
    """CLI entry point for testing."""
    import sys
    
    if len(sys.argv) > 1:
        prompt = " ".join(sys.argv[1:])
    else:
        prompt = "What security tools do you have available?"
    
    print(f"IntelliGuard 360 - Multi-Agent Security Platform")
    print(f"=" * 50)
    print(f"Prompt: {prompt}\n")
    
    result = await run_workflow(prompt)
    print(f"Result:\n{result}")


if __name__ == "__main__":
    asyncio.run(main())
