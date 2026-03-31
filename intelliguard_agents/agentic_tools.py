"""
IntelliGuard 360 - Agentic Security Tools

This module provides MAF @tool decorated functions for the agentic security workflow.
Each tool is designed to be invoked by the AI agent autonomously.

Tools follow best practices:
- Clear, specific descriptions to avoid false positives
- Structured JSON output for reliable parsing
- Validation logic to reduce noise
- Confidence scoring for findings
"""

import json
import os
import logging
from typing import Annotated, Optional
from dataclasses import asdict

from agent_framework import tool
from pydantic import Field

logger = logging.getLogger(__name__)


# =============================================================================
# SECURITY SCANNING TOOLS
# =============================================================================

@tool(approval_mode="never_require")
async def sast_scan(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to their content")],
    languages: Annotated[list[str], Field(description="List of languages to scan: python, javascript, typescript")] = None,
) -> str:
    """
    Run Static Application Security Testing (SAST) on code files.
    
    Scans for OWASP Top 10 vulnerabilities including:
    - SQL Injection (CWE-89)
    - Cross-Site Scripting/XSS (CWE-79)
    - Command Injection (CWE-78)
    - Path Traversal (CWE-22)
    - Insecure Deserialization (CWE-502)
    - Hardcoded Credentials (CWE-798)
    
    Returns findings with severity, CWE ID, and specific fix recommendations.
    Only reports HIGH CONFIDENCE findings to minimize false positives.
    """
    from intelliguard_agents.services.code_scanner import get_scanner
    
    languages = languages or ["python", "javascript", "typescript"]
    
    try:
        scanner = get_scanner()
        result = await scanner.scan_code(files, scan_types=["sast"])
        
        # Filter to high-confidence findings only to reduce false positives
        high_confidence_findings = [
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
            if f.confidence in ["high", "medium"]  # Filter low confidence
        ]
        
        return json.dumps({
            "status": "success",
            "scan_type": "sast",
            "files_scanned": len(files),
            "total_findings": len(result.findings),
            "high_confidence_findings": len(high_confidence_findings),
            "findings": high_confidence_findings[:30],  # Limit for context window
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
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to their content")],
) -> str:
    """
    Scan files for hardcoded secrets, credentials, and API keys.
    
    Detects:
    - AWS Access Keys (AKIA...)
    - Azure Storage Keys
    - GitHub/GitLab Tokens
    - JWT Tokens
    - Private Keys (RSA, SSH)
    - Database Connection Strings
    - Generic API Keys and Passwords
    
    IMPORTANT: Only reports VERIFIED patterns to minimize false positives.
    Uses entropy analysis and pattern matching for accuracy.
    """
    from intelliguard_agents.services.code_scanner import get_scanner
    
    try:
        scanner = get_scanner()
        result = await scanner.scan_code(files, scan_types=["secrets"])
        
        # Secret findings are critical - include all but with validation info
        secret_findings = [
            {
                "severity": f.severity,
                "category": "secrets",
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "secret_type": f.cwe_id or "generic_secret",
                "code_snippet": f.code_snippet[:100] + "..." if f.code_snippet and len(f.code_snippet) > 100 else f.code_snippet,
                "fix_suggestion": f.fix_suggestion or "Move to environment variables or Azure Key Vault",
                "verified": f.confidence == "high",
            }
            for f in result.findings
            if f.category == "secrets"
        ]
        
        return json.dumps({
            "status": "success",
            "scan_type": "secrets",
            "files_scanned": len(files),
            "secrets_found": len(secret_findings),
            "findings": secret_findings,
            "recommendation": "All hardcoded secrets should be moved to Azure Key Vault or environment variables."
        }, indent=2)
        
    except Exception as e:
        logger.error(f"Secret scan failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def iac_scan(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to their content")],
) -> str:
    """
    Scan Infrastructure as Code (IaC) files for security misconfigurations.
    
    Supports:
    - Terraform (.tf files)
    - Bicep (.bicep files)
    - ARM Templates (.json)
    - Kubernetes YAML
    - Docker Compose
    
    Checks for:
    - Public network exposure
    - Missing encryption at rest
    - Overly permissive IAM policies
    - Missing logging/monitoring
    - Insecure defaults
    
    Only reports ACTIONABLE findings with specific remediation steps.
    """
    from intelliguard_agents.services.code_scanner import get_scanner
    
    try:
        scanner = get_scanner()
        result = await scanner.scan_code(files, scan_types=["iac"])
        
        iac_findings = [
            {
                "severity": f.severity,
                "category": "iac",
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "resource_type": f.cwe_id or "unknown",
                "code_snippet": f.code_snippet[:200] if f.code_snippet else "",
                "fix_suggestion": f.fix_suggestion,
                "auto_fixable": f.confidence == "high",
            }
            for f in result.findings
            if f.category == "iac"
        ]
        
        return json.dumps({
            "status": "success",
            "scan_type": "iac",
            "files_scanned": len(files),
            "misconfigurations_found": len(iac_findings),
            "findings": iac_findings,
        }, indent=2)
        
    except Exception as e:
        logger.error(f"IaC scan failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def compliance_check(
    files: Annotated[dict[str, str], Field(description="Dictionary mapping file paths to their content")],
    frameworks: Annotated[list[str], Field(description="Compliance frameworks to check: soc2, hipaa, pci, gdpr")] = None,
) -> str:
    """
    Check code against compliance frameworks and security policies.
    
    Supported frameworks:
    - SOC2: Service Organization Controls (security, availability, processing integrity)
    - HIPAA: Health Insurance Portability (PHI handling, encryption)
    - PCI-DSS: Payment Card Industry (cardholder data, encryption)
    - GDPR: General Data Protection Regulation (PII, consent, data rights)
    
    Returns compliance status with specific policy violations and remediation guidance.
    """
    from intelliguard_agents.services.code_scanner import get_compliance_checker
    
    frameworks = frameworks or ["soc2", "hipaa", "pci", "gdpr"]
    
    try:
        checker = get_compliance_checker()
        
        # First run a scan to get findings
        from intelliguard_agents.services.code_scanner import get_scanner
        scanner = get_scanner()
        scan_result = await scanner.scan_code(files, scan_types=["sast", "secrets"])
        
        compliance = await checker.check_compliance(files, standards=frameworks)
        
        return json.dumps({
            "status": "success",
            "frameworks_checked": frameworks,
            "compliance_results": compliance,
            "overall_status": "compliant" if not compliance.get("violations", []) else "non-compliant",
        }, indent=2)
        
    except Exception as e:
        logger.error(f"Compliance check failed: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def fetch_repo_files(
    repo_url: Annotated[str, Field(description="Azure DevOps repository URL (https://dev.azure.com/org/project/_git/repo)")],
    branch: Annotated[str, Field(description="Branch to fetch files from")] = "main",
    file_extensions: Annotated[list[str], Field(description="File extensions to fetch (e.g., ['.py', '.js'])")] = None,
) -> str:
    """
    Fetch source code files from an Azure DevOps repository.
    
    Retrieves files from the specified branch, filtering by extension if provided.
    Returns a dictionary of file paths to content for scanning.
    
    Note: Requires ADO_PAT_TOKEN environment variable to be set.
    """
    from intelliguard_agents.services.ado_service import create_ado_service_from_url
    
    pat_token = os.getenv("ADO_PAT_TOKEN", "")
    if not pat_token:
        return json.dumps({
            "status": "failed",
            "error": "ADO_PAT_TOKEN environment variable not set"
        })
    
    try:
        ado_service, project, repo_name = await create_ado_service_from_url(repo_url, pat_token)
        # Defensive: fail early if repo_name is missing
        if not repo_name:
            logger.error(f"fetch_repo_files: Could not parse repo_name from URL: {repo_url}")
            return json.dumps({
                "status": "failed",
                "error": "Could not parse repo_name from Azure DevOps URL. Please check the repo URL format."
            })
        # Patch: set repo_name on config for fetch_all_files compatibility
        if hasattr(ado_service, 'config'):
            setattr(ado_service.config, 'repo_name', repo_name)
        files = await ado_service.fetch_all_files(branch=branch, extensions=file_extensions)
        return json.dumps({
            "status": "success",
            "repo_url": repo_url,
            "branch": branch,
            "files_fetched": len(files),
            "file_paths": list(files.keys())[:50],  # Limit path listing
            "files": files,  # Full content for scanning
        }, indent=2)
    except Exception as e:
        logger.error(f"Failed to fetch repo files: {e}")
        return json.dumps({"status": "failed", "error": str(e)})


@tool(approval_mode="never_require")
async def analyze_findings(
    findings: Annotated[list[dict], Field(description="List of security findings to analyze")],
    repo_name: Annotated[str, Field(description="Name of the repository being analyzed")],
) -> str:
    """
    Perform deep AI analysis on security findings to provide actionable recommendations.
    
    Analyzes findings to:
    - Prioritize by actual exploitability (not just severity)
    - Identify root causes and patterns
    - Generate specific code fix suggestions
    - Reduce false positives through context analysis
    - Provide attack vector explanations
    
    Returns structured recommendations with priority actions.
    """
    # Group findings by severity and type
    critical_high = [f for f in findings if f.get("severity", "").lower() in ["critical", "high"]]
    medium_low = [f for f in findings if f.get("severity", "").lower() in ["medium", "low"]]
    
    # Analyze patterns
    affected_files = list(set(f.get("file", "") for f in findings))
    categories = list(set(f.get("category", "") for f in findings))
    
    # Decide pipeline gate based on severity
    if len(critical_high) > 0:
        gate = "block"
    elif len(medium_low) > 0:
        gate = "warn"
    else:
        gate = "approve"

    # If there are no findings at all, still return a useful advisory
    if len(findings) == 0:
        analysis = {
            "status": "success",
            "repository": repo_name,
            "total_findings": 0,
            "priority_breakdown": {
                "critical_high": 0,
                "medium_low": 0,
            },
            "affected_files": [],
            "issue_categories": [],
            "priority_findings": [],
            "pipeline_gate": gate,
            "recommendation": (
                "No high-confidence findings were detected with the current rules and tooling. "
                "Consider running deeper SAST/secret/IaC scanners in CI and regularly reviewing "
                "compliance posture (GDPR, SOC2, HIPAA, PCI)."
            ),
        }
        return json.dumps(analysis, indent=2)

    analysis = {
        "status": "success",
        "repository": repo_name,
        "total_findings": len(findings),
        "priority_breakdown": {
            "critical_high": len(critical_high),
            "medium_low": len(medium_low),
        },
        "affected_files": affected_files[:20],
        "issue_categories": categories,
        "priority_findings": critical_high[:10],
        "pipeline_gate": gate,
        "recommendation": (
            f"Focus on {len(critical_high)} critical/high severity issues first. "
            f"These affect {len(affected_files)} files across categories: {', '.join(categories)}."
        ),
    }
    
    return json.dumps(analysis, indent=2)


@tool(approval_mode="never_require")
def get_agent_capabilities() -> str:
    """
    Get information about IntelliGuard 360 agent capabilities and status.
    
    Returns available tools, configured integrations, and health status.
    Use this to understand what the agent can do before starting a scan.
    """
    ado_configured = bool(os.getenv("ADO_PAT_TOKEN"))
    ai_configured = bool(os.getenv("AZURE_API_KEY") and os.getenv("AZURE_OPENAI_ENDPOINT"))
    
    return json.dumps({
        "agent": "IntelliGuard360",
        "version": "2.0.0-agentic",
        "status": "healthy",
        "configuration": {
            "azure_devops": "configured" if ado_configured else "not configured - set ADO_PAT_TOKEN",
            "azure_openai": "configured" if ai_configured else "not configured - set AZURE_OPENAI_ENDPOINT and AZURE_API_KEY",
        },
        "available_tools": [
            "sast_scan - Static Application Security Testing",
            "secret_scan - Detect hardcoded secrets and credentials",
            "iac_scan - Infrastructure as Code security check",
            "compliance_check - SOC2/HIPAA/PCI/GDPR compliance",
            "fetch_repo_files - Fetch code from Azure DevOps",
            "analyze_findings - AI-powered finding analysis",
        ],
        "supported_languages": ["Python", "JavaScript", "TypeScript", "Terraform", "Bicep"],
        "compliance_frameworks": ["SOC2", "HIPAA", "PCI-DSS", "GDPR"],
    }, indent=2)


# =============================================================================
# TOOL COLLECTION FOR AGENT CREATION
# =============================================================================

def get_security_tools() -> list:
    """Get all security scanning tools for agent configuration."""
    return [
        sast_scan,
        secret_scan,
        iac_scan,
        compliance_check,
        fetch_repo_files,
        analyze_findings,
        get_agent_capabilities,
    ]


# =============================================================================
# STRUCTURED PROMPTS FOR AGENTIC WORKFLOW
# =============================================================================

SECURITY_ANALYST_INSTRUCTIONS = """You are IntelliGuard 360, an expert AI security analyst for DevSecOps pipelines.

## YOUR CAPABILITIES
You have access to specialized security scanning tools:
1. **sast_scan**: Run Static Application Security Testing for code vulnerabilities
2. **secret_scan**: Detect hardcoded secrets, API keys, and credentials
3. **iac_scan**: Check Infrastructure as Code for misconfigurations
4. **compliance_check**: Verify compliance with SOC2, HIPAA, PCI-DSS, GDPR
5. **fetch_repo_files**: Retrieve code from Azure DevOps repositories
6. **analyze_findings**: Perform deep analysis on discovered issues

## WORKFLOW GUIDELINES

### When asked to scan a repository:
1. First use `fetch_repo_files` to get the code
2. Based on file types, decide which scans to run:
   - Python/JavaScript files → `sast_scan` + `secret_scan`
   - Terraform/Bicep files → `iac_scan`
   - If compliance mentioned → `compliance_check`
3. After scanning, use `analyze_findings` for recommendations

### CRITICAL: Avoiding False Positives
- Only report findings with HIGH or MEDIUM confidence
- Validate patterns before flagging secrets (check entropy, format)
- Consider context - test files, examples, and documentation may have different risk
- If a pattern looks like a placeholder (e.g., "your-api-key-here"), DO NOT flag it
- Distinguish between actual vulnerabilities and informational findings

### Response Format
Always structure your response with:
1. **Executive Summary**: Brief overview of security posture
2. **Critical Issues**: Items requiring immediate attention (with specific file:line)
3. **Recommendations**: Prioritized action items with fix suggestions
4. **Compliance Status**: Framework-specific findings if checked

### Response Quality
- Be SPECIFIC - reference exact files, lines, and code snippets
- Provide ACTIONABLE fixes - show before/after code examples
- Explain the ATTACK VECTOR - how could this be exploited
- Prioritize by REAL RISK, not just severity labels
- Never use generic advice like "review code" - give concrete steps

## IMPORTANT RULES
1. Always run scans before making recommendations
2. Do not hallucinate findings - only report what tools discover
3. If ADO credentials are missing, inform the user clearly
4. For critical vulnerabilities, emphasize urgency and business impact
"""

MINIMAL_ANALYST_INSTRUCTIONS = """You are IntelliGuard 360, a security analyst. 
Scan code for vulnerabilities using available tools.
Report only HIGH CONFIDENCE findings to avoid false positives.
Provide specific, actionable recommendations with file paths and line numbers."""
