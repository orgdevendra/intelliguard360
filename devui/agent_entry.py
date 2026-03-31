"""
IntelliGuard 360 - DevUI Agent Entry Point (Agentic Version)

This module creates an MAF-compatible agent using ResponsesClient for the Agent Inspector DevUI.
It uses the new @tool decorated functions for agentic workflow.

The agent can:
- Scan repositories for security vulnerabilities using autonomous tool selection
- Analyze findings with AI-powered recommendations
- Check compliance against security policies
- Provide agent health and status information

Updated to use:
- OpenAIResponsesClient (instead of deprecated ChatClient)
- @tool decorated functions from agentic_tools module
- Structured prompts to minimize false positives
"""

import asyncio
import json
import os
import sys
from typing import Optional

# Ensure project root is in path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from dotenv import load_dotenv
load_dotenv()

# Configuration
AZURE_OPENAI_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT", "")
AZURE_OPENAI_DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4.1")
AZURE_API_KEY = os.getenv("AZURE_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")



# ==========================================================================
# TOOL DEFINITIONS (standalone functions)
# ==========================================================================

async def scan_repository_impl(
    repo_url: str,
    branch: str = "main",
    scan_types: Optional[list] = None,
) -> str:
    """Implementation of repository scanning."""
    scan_types = scan_types or ["sast", "secrets", "iac", "compliance"]
    
    try:
        from intelliguard_agents.services.ado_service import create_ado_service_from_url
        from intelliguard_agents.services.code_scanner import get_scanner, get_compliance_checker
        
        pat_token = os.getenv("ADO_PAT_TOKEN", "")
        if not pat_token:
            return json.dumps({"error": "ADO_PAT_TOKEN not configured", "status": "failed"})
        
        ado_service = create_ado_service_from_url(repo_url, pat_token)
        files = await ado_service.fetch_all_files(branch=branch)
        
        scanner = get_scanner()
        scan_result = await scanner.scan_code(files, scan_types)
        
        compliance = {}
        if "compliance" in scan_types:
            checker = get_compliance_checker()
            compliance = checker.check_compliance(files, scan_result.findings)
        
        result = {
            "status": "success",
            "scan_id": scan_result.scan_id,
            "files_scanned": scan_result.files_scanned,
            "findings_count": len(scan_result.findings),
            "summary": scan_result.summary,
            "findings": [
                {
                    "severity": f.severity,
                    "category": f.category,
                    "file": f.file,
                    "line": f.line,
                    "message": f.message,
                    "cwe_id": f.cwe_id,
                }
                for f in scan_result.findings[:50]
            ],
            "compliance": compliance,
        }
        return json.dumps(result, indent=2)
        
    except Exception as e:
        return json.dumps({"error": str(e), "status": "failed"})


async def get_agent_status_impl() -> str:
    """Implementation of agent status check."""
    ado_configured = bool(os.getenv("ADO_PAT_TOKEN"))
    ai_configured = bool(AZURE_API_KEY and AZURE_OPENAI_ENDPOINT)
    
    return json.dumps({
        "agent": "IntelliGuard360SecurityAnalyst",
        "version": "1.0.0",
        "status": "healthy",
        "configuration": {
            "azure_devops": "configured" if ado_configured else "not configured",
            "azure_openai": "configured" if ai_configured else "not configured",
            "model": AZURE_OPENAI_DEPLOYMENT,
        },
        "tools": ["scan_repository", "analyze_findings", "check_compliance", "get_agent_status"],
        "capabilities": [
            "SAST scanning (Python, JavaScript/TypeScript)",
            "Secret detection",
            "IaC security (Terraform, Bicep)",
            "Compliance checking (SOC2, HIPAA, PCI-DSS, GDPR)",
            "AI-powered recommendations",
        ]
    }, indent=2)


def create_intelliguard_agent():
    """
    Create and return the IntelliGuard 360 agent for DevUI.
    
    Uses the new MAF ResponsesClient pattern with @tool decorated functions
    for agentic security scanning workflow.
    
    Returns:
        Agent: Configured MAF agent with security scanning tools
    """
    from agent_framework import Agent
    
    # Import agentic tools
    from intelliguard_agents.agentic_tools import (
        get_security_tools,
        SECURITY_ANALYST_INSTRUCTIONS,
    )
    
    # Determine which client to use based on available credentials
    client = None
    
    # Try Azure OpenAI first (preferred for enterprise)
    if AZURE_OPENAI_ENDPOINT and AZURE_API_KEY:
        try:
            from agent_framework.azure import AzureOpenAIResponsesClient
            endpoint = AZURE_OPENAI_ENDPOINT.replace("/openai/v1", "").rstrip("/")
            client = AzureOpenAIResponsesClient(
                endpoint=endpoint,
                deployment_name=AZURE_OPENAI_DEPLOYMENT,
                api_key=AZURE_API_KEY,
            )
            print(f"✅ Using Azure OpenAI ResponsesClient with deployment: {AZURE_OPENAI_DEPLOYMENT}")
        except ImportError:
            # Fall back to FoundryChatClient if AzureOpenAIResponsesClient not available
            try:
                from agent_framework.azure import FoundryChatClient
                endpoint = AZURE_OPENAI_ENDPOINT.replace("/openai/v1", "").rstrip("/")
                client = FoundryChatClient(
                    endpoint=endpoint,
                    model=AZURE_OPENAI_DEPLOYMENT,
                    api_key=AZURE_API_KEY,
                )
                print(f"✅ Using FoundryChatClient with model: {AZURE_OPENAI_DEPLOYMENT}")
            except ImportError:
                pass
    
    # Fall back to OpenAI ResponsesClient if Azure not configured
    if client is None and OPENAI_API_KEY:
        try:
            from agent_framework.openai import OpenAIResponsesClient
            client = OpenAIResponsesClient()
            print("✅ Using OpenAI ResponsesClient")
        except ImportError:
            pass
    
    if client is None:
        raise ValueError(
            "No AI client available. Configure one of:\n"
            "  - AZURE_OPENAI_ENDPOINT + AZURE_API_KEY (Azure OpenAI)\n"
            "  - OPENAI_API_KEY (OpenAI)"
        )
    
    # Get security tools from agentic_tools module
    security_tools = get_security_tools()
    
    # Create the agent with ResponsesClient and agentic tools
    agent = Agent(
        client=client,
        name="IntelliGuard360",
        instructions=SECURITY_ANALYST_INSTRUCTIONS,
        tools=security_tools,
    )
    
    return agent


# Global agent instance for DevUI
_agent = None

def get_agent():
    """Get or create the agent instance."""
    global _agent
    if _agent is None:
        _agent = create_intelliguard_agent()
    return _agent
