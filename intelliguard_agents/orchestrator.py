"""IntelliGuard 360 Orchestrator.

FastAPI application exposing endpoints to run the unified multi-agent workflow.
"""

import logging
import os
from typing import Annotated

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

from intelliguard_agents.models import PRContext
from intelliguard_agents.workflow_engine import IntelliGuardWorkflow, detect_changed_files
from config.settings import AppSettings
from observability.telemetry import Telemetry
from services.prompt_registry import PromptRegistry
from tools.tool_facade import CostToolFacade, SecurityToolFacade

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="IntelliGuard 360 Orchestrator",
    description="Unified multi-agent DevSecOps intelligence platform",
    version="2.0.0",
)

settings = AppSettings.from_env()
prompt_registry = PromptRegistry(settings.prompts_dir)
telemetry = Telemetry(logger, enabled=settings.enable_telemetry)
workflow = IntelliGuardWorkflow(
    prompts=prompt_registry,
    security_tools=SecurityToolFacade(),
    cost_tools=CostToolFacade(),
    test_min_coverage=settings.test_min_coverage,
    iac_cost_threshold_usd=settings.iac_cost_threshold_usd,
)


def _build_context(
    repo: str,
    pr_id: int,
    branch: str,
    mode: str,
    changed_files: list[str] | None,
) -> PRContext:
    return PRContext(
        repo=repo,
        pr_id=pr_id,
        branch=branch,
        mode=mode,
        changed_files=detect_changed_files(changed_files),
    )


# ============================================================================
# HEALTH CHECK
# ============================================================================
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "version": "2.0.0",
        "runtime": {
            "risk_threshold": settings.risk_threshold,
            "test_min_coverage": settings.test_min_coverage,
            "iac_cost_threshold_usd": settings.iac_cost_threshold_usd,
            "telemetry": settings.enable_telemetry,
        },
        "prompts": prompt_registry.list_available(),
        "agents": {
            "scan": "ready",
            "compliance": "ready",
            "cve_watcher": "ready",
            "auto_remediation": "ready",
            "optimization": "ready",
            "test": "ready",
            "architecture": "ready",
            "scorer": "ready",
            "cost_guardrail": "ready",
            "approval": "ready",
            "posture": "ready",
            "multi_cloud_adapter": "ready",
        },
    }


# ============================================================================
# SCAN ENDPOINT (PR-triggered)
# ============================================================================
@app.post("/scan")
async def run_scan(
    repo: str,
    pr_id: int,
    branch: str = "main",
    changed_files: Annotated[list[str] | None, Query()] = None,
):
    """
    Run quick scan on PR changes
    
    Args:
        repo: Repository name
        pr_id: Pull request ID
        branch: Target branch (default: main)
    
    Returns:
        Scan results with findings
    """
    logger.info(f"Starting scan for {repo} PR #{pr_id}")
    trace_id = telemetry.new_trace_id()
    
    try:
        context = _build_context(repo, pr_id, branch, "pr", changed_files)
        assessment = await workflow.assess(context)
        telemetry.event("scan.completed", trace_id, repo=repo, pr_id=pr_id, findings=len(assessment.scan.findings))
        result = {
            "trace_id": trace_id,
            "action": "scan",
            "repo": repo,
            "pr_id": pr_id,
            "branch": branch,
            "scan": assessment.scan.model_dump(),
            "compliance": assessment.compliance.model_dump(),
            "cve_watcher": assessment.cve_watcher.model_dump(),
            "auto_remediation": assessment.auto_remediation.model_dump(),
        }
        return JSONResponse(content=result, status_code=200)
    
    except Exception as e:
        logger.error(f"Scan failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# OPTIMIZE ENDPOINT
# ============================================================================
@app.post("/optimize")
async def run_optimization(
    repo: str,
    pr_id: int,
    changed_files: Annotated[list[str] | None, Query()] = None,
):
    """Run code optimization analysis"""
    logger.info(f"Starting optimization for {repo} PR #{pr_id}")
    trace_id = telemetry.new_trace_id()
    
    try:
        context = _build_context(repo, pr_id, "main", "pr", changed_files)
        assessment = await workflow.assess(context)
        telemetry.event("optimize.completed", trace_id, repo=repo, pr_id=pr_id, suggestions=len(assessment.optimization.suggestions))
        result = {
            "trace_id": trace_id,
            "action": "optimize",
            "repo": repo,
            "pr_id": pr_id,
            "optimization": assessment.optimization.model_dump(),
            "architecture": assessment.architecture.model_dump(),
        }
        return JSONResponse(content=result, status_code=200)
    
    except Exception as e:
        logger.error(f"Optimization failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# TEST GENERATION ENDPOINT
# ============================================================================
@app.post("/generate-tests")
async def generate_tests(
    repo: str,
    pr_id: int,
    language: str = "python",
    changed_files: Annotated[list[str] | None, Query()] = None,
):
    """Generate unit tests for changed code"""
    logger.info(f"Generating tests for {repo} PR #{pr_id} ({language})")
    trace_id = telemetry.new_trace_id()
    
    try:
        context = _build_context(repo, pr_id, "main", "pr", changed_files)
        assessment = await workflow.assess(context)
        telemetry.event("tests.generated", trace_id, repo=repo, pr_id=pr_id, generated=assessment.tests.generated_tests)
        result = {
            "trace_id": trace_id,
            "action": "generate_tests",
            "repo": repo,
            "pr_id": pr_id,
            "language": language,
            "tests": assessment.tests.model_dump(),
        }
        return JSONResponse(content=result, status_code=200)
    
    except Exception as e:
        logger.error(f"Test generation failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# RISK SCORE ENDPOINT
# ============================================================================
@app.post("/score-risk")
async def score_risk(
    repo: str,
    pr_id: int,
    changed_files: Annotated[list[str] | None, Query()] = None,
):
    """Calculate deployment risk and generate recommendation"""
    logger.info(f"Scoring risk for {repo} PR #{pr_id}")
    trace_id = telemetry.new_trace_id()
    
    try:
        context = _build_context(repo, pr_id, "main", "pr", changed_files)
        assessment = await workflow.assess(context)
        telemetry.event("risk.scored", trace_id, repo=repo, pr_id=pr_id, risk=assessment.risk.risk_level, score=assessment.risk.score)
        result = {
            "trace_id": trace_id,
            "action": "score_risk",
            "repo": repo,
            "pr_id": pr_id,
            "risk": assessment.risk.model_dump(),
            "cost_guardrail": assessment.cost_guardrail.model_dump(),
        }
        return JSONResponse(content=result, status_code=200)
    
    except Exception as e:
        logger.error(f"Risk scoring failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# APPROVAL GATE ENDPOINT
# ============================================================================
@app.post("/approval-gate")
async def approval_gate(
    repo: str,
    pr_id: int,
    action: str = "create",
    changed_files: Annotated[list[str] | None, Query()] = None,
):
    """
    Manage approval workflow
    
    Actions:
    - create: Create approval checklist
    - approve: Record approval from reviewer
    - status: Get approval status
    """
    logger.info(f"Approval gate action '{action}' for {repo} PR #{pr_id}")
    trace_id = telemetry.new_trace_id()
    
    try:
        context = _build_context(repo, pr_id, "main", "release", changed_files)
        assessment = await workflow.assess(context)
        telemetry.event(
            "approval.evaluated",
            trace_id,
            repo=repo,
            pr_id=pr_id,
            required_approvers=assessment.approval.required_approvers,
            deployment_ready=assessment.approval.deployment_ready,
        )
        result = {
            "trace_id": trace_id,
            "action": "approval_gate",
            "repo": repo,
            "pr_id": pr_id,
            "gate_action": action,
            "risk": assessment.risk.model_dump(),
            "approval": assessment.approval.model_dump(),
        }
        return JSONResponse(content=result, status_code=200)
    
    except Exception as e:
        logger.error(f"Approval gate failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ORCHESTRATE ENDPOINT (Full pipeline)
# ============================================================================
@app.post("/orchestrate")
async def orchestrate(
    repo: str,
    pr_id: int,
    mode: str = "pr",
    branch: str = "main",
    changed_files: Annotated[list[str] | None, Query()] = None,
):
    """
    Run full multi-agent orchestration
    
    Modes:
    - pr: Quick PR scan (scan + test + scorer)
    - main: Deep main branch scan
    - release: Pre-release approval gate
    """
    logger.info(f"Starting orchestration for {repo} PR #{pr_id} in mode '{mode}'")
    trace_id = telemetry.new_trace_id()
    
    try:
        if mode not in {"pr", "main", "release"}:
            raise ValueError(f"Invalid mode: {mode}")

        context = _build_context(repo, pr_id, branch, mode, changed_files)
        assessment = await workflow.assess(context)
        telemetry.event(
            "orchestrate.completed",
            trace_id,
            repo=repo,
            pr_id=pr_id,
            mode=mode,
            risk=assessment.risk.risk_level,
            score=assessment.risk.score,
        )

        result = {
            "trace_id": trace_id,
            "action": "orchestrate",
            "status": "completed",
            "mode": mode,
            "agents": [
                "scan_agent",
                "compliance_guardian_agent",
                "cve_watcher_agent",
                "auto_remediation_agent",
                "optimization_agent",
                "unit_test_agent",
                "architecture_review_agent",
                "risk_scorer_agent",
                "cost_guardrail_agent",
                "approval_gate_agent",
                "posture_dashboard_agent",
                "multi_cloud_adapter_agent",
            ],
            "assessment": assessment.model_dump(),
        }
        return JSONResponse(content=result, status_code=200)
    
    except Exception as e:
        logger.error(f"Orchestration failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# STATUS ENDPOINT
# ============================================================================
@app.get("/status/{repo}/{pr_id}")
async def get_status(repo: str, pr_id: int):
    """Get orchestration status for a PR"""
    logger.info(f"Checking status for {repo} PR #{pr_id}")
    
    try:
        return {
            "repo": repo,
            "pr_id": pr_id,
            "status": "ready-for-assessment",
            "agents": {
                "scan": {"status": "ready"},
                "compliance": {"status": "ready"},
                "cve_watcher": {"status": "ready"},
                "auto_remediation": {"status": "ready"},
                "optimization": {"status": "ready"},
                "test": {"status": "ready"},
                "architecture": {"status": "ready"},
                "scorer": {"status": "ready"},
                "cost_guardrail": {"status": "ready"},
                "approval": {"status": "ready"},
                "posture_dashboard": {"status": "ready"},
                "multi_cloud_adapter": {"status": "ready"},
            },
        }
    
    except Exception as e:
        logger.error(f"Status check failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/prompts")
async def list_prompts():
    """Expose available prompt templates for DevUI and diagnostics."""
    return {
        "count": len(prompt_registry.list_available()),
        "prompts": prompt_registry.list_available(),
    }


@app.get("/design-flow")
async def design_flow():
    """Return the canonical IntelliGuard flow for UI rendering."""
    return {
        "flow": [
            "PR Trigger",
            "Fan-out: Scan + Compliance + CVE + Optimization + Tests + Architecture",
            "Auto-remediation planning",
            "Fan-in: Risk scoring",
            "Cost guardrail check",
            "Approval gate routing",
            "Posture metrics update",
            "PR summary + audit telemetry",
        ]
    }


@app.post("/assess")
async def assess(context: PRContext):
    """Single payload endpoint for full IntelliGuard 360 assessment."""
    trace_id = telemetry.new_trace_id()
    try:
        result = await workflow.assess(context)
        telemetry.event(
            "assess.completed",
            trace_id,
            repo=context.repo,
            pr_id=context.pr_id,
            risk=result.risk.risk_level,
            score=result.risk.score,
        )
        payload = result.model_dump()
        payload["trace_id"] = trace_id
        return payload
    except Exception as e:
        logger.error(f"Assessment failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# MAIN
# ============================================================================
def main():
    """Start the orchestrator server"""
    import argparse
    
    parser = argparse.ArgumentParser(description="IntelliGuard 360 Orchestrator")
    parser.add_argument("--mode", default="server", choices=["server", "cli"],
                       help="Run mode (server or CLI)")
    parser.add_argument("--host", default="127.0.0.1", help="Server host")
    parser.add_argument("--port", type=int, default=8000, help="Server port")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    
    args = parser.parse_args()
    
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    if args.mode == "server":
        logger.info(f"Starting orchestrator server on {args.host}:{args.port}")
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level="info" if not args.debug else "debug"
        )
    else:
        logger.info("CLI mode not implemented yet")
        print("Usage: POST to http://localhost:8000/assess or /orchestrate")


if __name__ == "__main__":
    main()
