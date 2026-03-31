# =====================
# HELPER FUNCTIONS
# =====================
async def run_ai_analysis(files, findings, compliance, repo_name):
	# Placeholder for AI-powered analysis (e.g., GPT-4.1 via Azure OpenAI)
	# In production, this would call the MAF agent or Azure OpenAI endpoint
	# For now, return None or a mock result
	return None

def get_risk_level(score: int) -> str:
	if score >= 70:
		return "critical"
	elif score >= 50:
		return "high"
	elif score >= 25:
		return "medium"
	return "low"

async def run_demo_scan(scan_id: str, repo_name: str, scan_types: list[str]):
	import random
	import asyncio
	from datetime import datetime
	# Simulate scanning progress
	for progress, message in [
		(20, "Analyzing code structure..."),
		(40, "Running SAST scan..."),
		(60, "Checking for secrets..."),
		(80, "Evaluating compliance..."),
	]:
		update_scan_status(scan_id, progress=progress, message=message)
		await asyncio.sleep(1)
	demo_findings = [
		{
			"id": "demo_001",
			"tool": "pattern-scanner",
			"severity": "high",
			"category": "secrets",
			"file": "/src/config.py",
			"line": 15,
			"message": "Potential API key detected in code",
			"code_snippet": "API_KEY = 'sk-demo-key-12345...'",
			"fix_suggestion": "Use environment variables for API keys",
		},
		{
			"id": "demo_002",
			"tool": "pattern-scanner",
			"severity": "medium",
			"category": "sast",
			"file": "/src/database.py",
			"line": 42,
			"message": "SQL query uses string concatenation",
			"code_snippet": "query = 'SELECT * FROM users WHERE id=' + user_id",
			"cwe_id": "CWE-89",
			"fix_suggestion": "Use parameterized queries to prevent SQL injection",
		},
		{
			"id": "demo_003",
			"tool": "pattern-scanner",
			"severity": "critical",
			"category": "iac",
			"file": "/terraform/main.tf",
			"line": 23,
			"message": "S3 bucket allows public access",
			"code_snippet": 'acl = "public-read"',
			"fix_suggestion": "Restrict bucket access to specific IAM roles",
		},
	]
	result = {
		"repo_name": repo_name,
		"branch": "main",
		"pr_id": None,
		"files_scanned": 15,
		"scan_id": scan_id,
		"timestamp": datetime.now().isoformat(),
		"duration_seconds": 4.5,
		"findings": demo_findings,
		"summary": {
			"total_findings": len(demo_findings),
			"by_severity": {"critical": 1, "high": 1, "medium": 1, "low": 0},
			"by_category": {"secrets": 1, "sast": 1, "iac": 1},
		},
		"risk_score": 65,
		"risk_level": "high",
		"compliance": {
			"compliant": False,
			"score": 75,
			"violations": [
				{
					"standard": "SOC2",
					"file": "/src/config.py",
					"type": "Credential Management",
					"message": "Credentials should not be stored in code",
					"severity": "high",
				}
			],
		},
		"test_suggestions": {
			"files_analyzed": 5,
			"test_suggestions": [
				{
					"file": "/src/database.py",
					"type": "function",
					"name": "get_user",
					"test_name": "test_get_user",
					"test_cases": ["test_get_user_valid_id", "test_get_user_invalid_id", "test_get_user_sql_injection"],
					"priority": "high",
				}
			],
			"estimated_tests_needed": 8,
		},
		"recommendations": [
			{"title": "Implement Secret Management", "description": "Use Azure Key Vault or similar service to manage secrets"},
			{"title": "Add Input Validation", "description": "Implement input validation for all user inputs to prevent injection attacks"},
			{"title": "Enable Encryption", "description": "Ensure all data at rest and in transit is encrypted"},
		],
	}
	update_scan_status(
		scan_id,
		status="completed",
		progress=100,
		message="Demo scan completed",
		result=result,
		completed_at=datetime.now().isoformat(),
	)
# =====================
# REQUIRED IMPORTS
# =====================
import os
import json
import asyncio
import logging
from typing import Optional
from dataclasses import dataclass, asdict
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse

# Import referenced classes and functions
from intelliguard_agents.services.ado_service import ADOService, ADOConfig, parse_ado_url
from intelliguard_agents.services.code_scanner import get_scanner, get_compliance_checker, ScanResult


# --- BEGIN FULL RESTORE FROM portal-old.py ---
import os
import json
import asyncio
import logging
from typing import Optional
from dataclasses import dataclass, asdict, field
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse
from intelliguard_agents.services.ado_service import ADOService, ADOConfig, parse_ado_url
from intelliguard_agents.services.code_scanner import get_scanner, get_compliance_checker, ScanResult
from pydantic import BaseModel
from datetime import datetime

logger = logging.getLogger("intelliguard_agents.portal")
logging.basicConfig(level=logging.INFO)

app = FastAPI()

PORTAL_HTML = r"""
<!DOCTYPE html>
<html lang=\"en\">
<head>
	<meta charset=\"UTF-8\">
	<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">
	<title>IntelliGuard 360 - Developer Portal</title>
	<link href=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css\" rel=\"stylesheet\">
	<link href=\"https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css\" rel=\"stylesheet\">
	<style>
		:root {
			--primary-color: #0078d4;
			--secondary-color: #106ebe;
			--success-color: #107c10;
			--warning-color: #ff8c00;
			--danger-color: #d13438;
			--dark-bg: #1b1b1b;
			--card-bg: #2d2d2d;
			--text-color: #ffffff;
			--text-muted: #a0a0a0;
		}
		body {
			background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
			min-height: 100vh;
			color: var(--text-color);
			font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
		}
	</style>
</head>
<body>
	<div class=\"container py-5\">
		<h1 class=\"text-center\">IntelliGuard 360 - Developer Portal</h1>
		<p class=\"text-center text-muted\">Web UI for developers to submit repos for security scanning and view results.</p>
	</div>
	<script>
	// Minimal JS to show UI is working
	window.onload = function() {
		console.log('IntelliGuard Portal loaded');
	};
	</script>
</body>
</html>
"""

class ScanRequest(BaseModel):
	repo_url: str
	branch: Optional[str] = "main"
	pr_id: Optional[int] = None
	scan_types: Optional[list[str]] = None
	pat_token: Optional[str] = None

@dataclass
class ScanStatus:
	scan_id: str
	status: str
	progress: int = 0
	message: str = ""
	result: dict = field(default_factory=dict)
	started_at: str = ""
	completed_at: str = ""

_scan_jobs = {}

def update_scan_status(scan_id, **kwargs):
	status = _scan_jobs.get(scan_id)
	if not status:
		status = ScanStatus(scan_id=scan_id, status="pending", progress=0, message="Initializing")
		_scan_jobs[scan_id] = status
	for k, v in kwargs.items():
		setattr(status, k, v)
	_scan_jobs[scan_id] = status

def get_scan_status(scan_id):
	return _scan_jobs.get(scan_id)

@app.get("/", response_class=HTMLResponse)
async def portal_home():
	return HTMLResponse(content=PORTAL_HTML)

@app.get("/api/health")
async def api_health():
	return {
		"status": "healthy",
		"service": "IntelliGuard Developer Portal",
		"version": "2.0.0",
		"ado_configured": ADOConfig().is_configured,
	}

@app.post("/api/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
	import uuid
	scan_id = f"scan_{uuid.uuid4().hex[:8]}"
	_scan_jobs[scan_id] = ScanStatus(
		scan_id=scan_id,
		status="pending",
		progress=0,
		message="Initializing scan...",
		started_at=datetime.now().isoformat(),
	)
	background_tasks.add_task(
		run_scan_job,
		scan_id,
		request.repo_url,
		request.branch,
		request.pr_id,
		request.scan_types,
		request.pat_token,
	)
	return {"scan_id": scan_id, "status": "pending"}

@app.get("/api/scan/{scan_id}/status")
async def get_scan_status_endpoint(scan_id: str):
	status = get_scan_status(scan_id)
	if not status:
		raise HTTPException(status_code=404, detail="Scan not found")
	return status

@app.post("/api/scan/local")
async def scan_local_files(files: dict[str, str], scan_types: list[str] = None):
	scanner = get_scanner()
	scan_types = scan_types or ["sast", "secrets", "iac"]
	result = await scanner.scan_code(files, scan_types)
	if "compliance" in (scan_types or []):
		compliance_checker = get_compliance_checker()
		compliance = await compliance_checker.check_compliance(files)
		result.compliance = compliance
	return {
		"scan_id": result.scan_id,
		"findings": [asdict(f) for f in result.findings],
		"summary": result.summary,
		"compliance": getattr(result, "compliance", {}),
	}

async def run_scan_job(
	scan_id: str,
	repo_url: str,
	branch: str,
	pr_id: Optional[int],
	scan_types: list[str],
	pat_token: Optional[str],
):
	try:
		update_scan_status(scan_id, status="running", progress=5, message="Connecting to Azure DevOps...")
		org, project, repo_name = parse_ado_url(repo_url)
		logger.info(f"Parsed ADO URL - Org: {org}, Project: {project}, Repo: {repo_name}")
		if not org:
			update_scan_status(
				scan_id,
				status="failed",
				message="Invalid Azure DevOps URL. Expected format: https://dev.azure.com/org/project/_git/repo"
			)
			return
		effective_pat = pat_token or os.getenv("ADO_PAT_TOKEN", "")
		logger.info(f"PAT token provided: {'Yes (from UI)' if pat_token else ('Yes (from env)' if effective_pat else 'No')}")
		config = ADOConfig(
			organization=org,
			project=project,
			pat_token=effective_pat,
		)
		if not config.is_configured:
			logger.warning("ADO not configured (no PAT token) - running in DEMO MODE")
			update_scan_status(scan_id, progress=10, message="Running in demo mode (no PAT token provided)...")
			await run_demo_scan(scan_id, repo_name, scan_types)
			return
		logger.info(f"Connecting to ADO: {config.base_url}/{project}/_git/{repo_name}")
		ado_service = ADOService(config)
		try:
			update_scan_status(scan_id, progress=10, message=f"Fetching files from {repo_name}...")
			if pr_id:
				logger.info(f"Fetching PR #{pr_id} files...")
				pr_info, files = await ado_service.fetch_pr_files_for_scan(repo_name, pr_id, project)
				if not pr_info:
					update_scan_status(scan_id, status="failed", message=f"Pull request #{pr_id} not found")
					return
				logger.info(f"PR has {len(pr_info.changed_files)} changed files")
			else:
				logger.info(f"Fetching all files from branch: {branch}")
				file_contents = await ado_service.fetch_files_for_scan(repo_name, branch=branch, project=project)
				files = {path: fc.content for path, fc in file_contents.items()}
				logger.info(f"Fetched {len(files)} files from repo")
			if not files:
				error_msg = "No files found to scan. Check repo access and PAT token permissions."
				logger.error(error_msg)
				update_scan_status(scan_id, status="failed", message=error_msg)
				return
			logger.info(f"Files to scan: {list(files.keys())[:10]}{'...' if len(files) > 10 else ''}")
			update_scan_status(
				scan_id,
				progress=30,
				message=f"Orchestrating agentic workflow for {len(files)} files..."
			)
			from intelliguard_agents import security_workflow
			old_pat = os.environ.get("ADO_PAT_TOKEN")
			if effective_pat:
				os.environ["ADO_PAT_TOKEN"] = effective_pat
			try:
				prompt = (
					f"Perform a full security assessment for repository {repo_name} "
					f"(repo_url={repo_url}, branch={branch}, pr_id={pr_id}) and return a JSON object with keys: "
					"repo_name, scan_id, files_scanned, findings (list), summary, risk_score, risk_level, compliance, test_suggestions, recommendations"
				)
				agent = security_workflow.create_intelliguard_workflow_agent()
				agent_output = await agent.run(prompt)
				try:
					if hasattr(agent_output, 'text'):
						agent_text = agent_output.text
					else:
						agent_text = str(agent_output)
					parsed = json.loads(agent_text)
				except Exception:
					parsed = {"agent_text": str(agent_output)}
				scan_result = parsed
				compliance_result = parsed.get("compliance", {}) if isinstance(parsed, dict) else {}
				test_suggestions = parsed.get("test_suggestions", {}) if isinstance(parsed, dict) else []
				recommendations = parsed.get("recommendations", []) if isinstance(parsed, dict) else []
				risk_score = parsed.get("risk_score", 0) if isinstance(parsed, dict) else 0
			finally:
				if old_pat is None:
					os.environ.pop("ADO_PAT_TOKEN", None)
				else:
					os.environ["ADO_PAT_TOKEN"] = old_pat
			ai_analysis = None
			try:
				ai_analysis = await run_ai_analysis(
					files=files,
					findings=scan_result.findings,
					compliance=compliance_result,
					repo_name=repo_name,
				)
				if ai_analysis:
					logger.info("AI analysis completed successfully")
					if ai_analysis.get("recommendations"):
						recommendations.extend(ai_analysis["recommendations"])
			except Exception as e:
				logger.warning(f"AI analysis skipped (non-critical): {e}")
			if isinstance(scan_result, dict):
				scan_id_val = scan_result.get("scan_id") or scan_id
				timestamp_val = scan_result.get("timestamp")
				duration_val = scan_result.get("duration_seconds")
				findings_val = scan_result.get("findings", [])
				summary_val = scan_result.get("summary", {})
			else:
				scan_id_val = getattr(scan_result, "scan_id", scan_id)
				timestamp_val = getattr(scan_result, "timestamp", None)
				duration_val = getattr(scan_result, "duration_seconds", None)
				findings_val = [asdict(f) for f in getattr(scan_result, "findings", [])]
				summary_val = getattr(scan_result, "summary", {})
			ai_analysis_val = None
			if isinstance(scan_result, dict):
				ai_analysis_val = scan_result.get("ai_analysis") or scan_result.get("agent_text")
			result = {
				"repo_name": repo_name,
				"branch": branch,
				"pr_id": pr_id,
				"files_scanned": len(files),
				"scan_id": scan_id_val,
				"timestamp": timestamp_val,
				"duration_seconds": duration_val,
				"findings": findings_val,
				"summary": summary_val,
				"risk_score": risk_score,
				"risk_level": get_risk_level(risk_score),
				"compliance": compliance_result,
				"test_suggestions": test_suggestions,
				"recommendations": recommendations,
				"ai_analysis": ai_analysis_val,
			}
			update_scan_status(
				scan_id,
				status="completed",
				progress=100,
				message="Scan completed successfully",
				result=result,
				completed_at=datetime.now().isoformat(),
			)
		finally:
			await ado_service.close()
	except Exception as e:
		logger.exception(f"Scan job failed: {e}")
		update_scan_status(
			scan_id,
			status="failed",
			message=f"Scan failed: {str(e)}",
		)

async def run_demo_scan(scan_id: str, repo_name: str, scan_types: list[str]):
	import random
	import asyncio
	from datetime import datetime
	for progress, message in [
		(20, "Analyzing code structure..."),
		(40, "Running SAST scan..."),
		(60, "Checking for secrets..."),
		(80, "Evaluating compliance..."),
	]:
		update_scan_status(scan_id, progress=progress, message=message)
		await asyncio.sleep(1)
	demo_findings = [
		{
			"id": "demo_001",
			"tool": "pattern-scanner",
			"severity": "high",
			"category": "secrets",
			"file": "/src/config.py",
			"line": 15,
			"message": "Potential API key detected in code",
			"code_snippet": "API_KEY = 'sk-demo-key-12345...'",
			"fix_suggestion": "Use environment variables for API keys",
		},
		{
			"id": "demo_002",
			"tool": "pattern-scanner",
			"severity": "medium",
			"category": "sast",
			"file": "/src/database.py",
			"line": 42,
			"message": "SQL query uses string concatenation",
			"code_snippet": "query = 'SELECT * FROM users WHERE id=' + user_id",
			"cwe_id": "CWE-89",
			"fix_suggestion": "Use parameterized queries to prevent SQL injection",
		},
		{
			"id": "demo_003",
			"tool": "pattern-scanner",
			"severity": "critical",
			"category": "iac",
			"file": "/terraform/main.tf",
			"line": 23,
			"message": "S3 bucket allows public access",
			"code_snippet": 'acl = "public-read"',
			"fix_suggestion": "Restrict bucket access to specific IAM roles",
		},
	]
	result = {
		"repo_name": repo_name,
		"branch": "main",
		"pr_id": None,
		"files_scanned": 15,
		"scan_id": scan_id,
		"timestamp": datetime.now().isoformat(),
		"duration_seconds": 4.5,
		"findings": demo_findings,
		"summary": {
			"total_findings": len(demo_findings),
			"by_severity": {"critical": 1, "high": 1, "medium": 1, "low": 0},
			"by_category": {"secrets": 1, "sast": 1, "iac": 1},
		},
		"risk_score": 65,
		"risk_level": "high",
		"compliance": {
			"compliant": False,
			"score": 75,
			"violations": [
				{
					"standard": "SOC2",
					"file": "/src/config.py",
					"type": "Credential Management",
					"message": "Credentials should not be stored in code",
					"severity": "high",
				}
			],
		},
		"test_suggestions": {
			"files_analyzed": 5,
			"test_suggestions": [
				{
					"file": "/src/database.py",
					"type": "function",
					"name": "get_user",
					"test_name": "test_get_user",
					"test_cases": ["test_get_user_valid_id", "test_get_user_invalid_id", "test_get_user_sql_injection"],
					"priority": "high",
				}
			],
			"estimated_tests_needed": 8,
		},
		"recommendations": [
			{"title": "Implement Secret Management", "description": "Use Azure Key Vault or similar service to manage secrets"},
			{"title": "Add Input Validation", "description": "Implement input validation for all user inputs to prevent injection attacks"},
			{"title": "Enable Encryption", "description": "Ensure all data at rest and in transit is encrypted"},
		],
	}
	update_scan_status(
		scan_id,
		status="completed",
		progress=100,
		message="Demo scan completed",
		result=result,
		completed_at=datetime.now().isoformat(),
	)

def get_risk_level(score: int) -> str:
	if score >= 70:
		return "critical"
	elif score >= 50:
		return "high"
	elif score >= 25:
		return "medium"
	return "low"

def main():
	import uvicorn
	port = int(os.getenv("PORTAL_PORT", "8080"))
	host = os.getenv("PORTAL_HOST", "127.0.0.1")
	print("=" * 60)
	print("IntelliGuard 360 - Developer Portal")
	print("=" * 60)
	print(f"Portal URL: http://{host}:{port}")
	print(f"API Docs: http://{host}:{port}/docs")
	print("=" * 60)
	uvicorn.run("intelliguard_agents.portal:app", host=host, port=port, reload=False)

if __name__ == "__main__":
	main()



# =====================
# MODELS AND JOB STATE
# =====================
from pydantic import BaseModel
class ScanRequest(BaseModel):
	repo_url: str
	branch: Optional[str] = "main"
	pr_id: Optional[int] = None
	scan_types: Optional[list[str]] = None
	pat_token: Optional[str] = None

from dataclasses import dataclass, field
from datetime import datetime

@dataclass
class ScanStatus:
	scan_id: str
	status: str
	progress: int = 0
	message: str = ""
	result: dict = field(default_factory=dict)
	started_at: str = ""
	completed_at: str = ""

_scan_jobs = {}

def update_scan_status(scan_id, **kwargs):
	status = _scan_jobs.get(scan_id)
	if not status:
		status = ScanStatus(scan_id=scan_id, status="pending", progress=0, message="Initializing")
		_scan_jobs[scan_id] = status
	for k, v in kwargs.items():
		setattr(status, k, v)
	_scan_jobs[scan_id] = status

def get_scan_status(scan_id):
	return _scan_jobs.get(scan_id)

# =====================
# API ENDPOINTS
# =====================
@app.get("/", response_class=HTMLResponse)
async def portal_home():
	return HTMLResponse(content=PORTAL_HTML)

@app.get("/api/health")
async def api_health():
	return {
		"status": "healthy",
		"service": "IntelliGuard Developer Portal",
		"version": "2.0.0",
		"ado_configured": ADOConfig().is_configured,
	}

@app.post("/api/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
	import uuid
	scan_id = f"scan_{uuid.uuid4().hex[:8]}"
	_scan_jobs[scan_id] = ScanStatus(
		scan_id=scan_id,
		status="pending",
		progress=0,
		message="Initializing scan...",
		started_at=datetime.now().isoformat(),
	)
	background_tasks.add_task(
		run_scan_job,
		scan_id,
		request.repo_url,
		request.branch,
		request.pr_id,
		request.scan_types,
		request.pat_token,
	)
	return {"scan_id": scan_id, "status": "pending"}

@app.get("/api/scan/{scan_id}/status")
async def get_scan_status_endpoint(scan_id: str):
	status = get_scan_status(scan_id)
	if not status:
		raise HTTPException(status_code=404, detail="Scan not found")
	return status

@app.post("/api/scan/local")
async def scan_local_files(files: dict[str, str], scan_types: list[str] = None):
	scanner = get_scanner()
	scan_types = scan_types or ["sast", "secrets", "iac"]
	result = await scanner.scan_code(files, scan_types)
	if "compliance" in (scan_types or []):
		compliance_checker = get_compliance_checker()
		compliance = await compliance_checker.check_compliance(files)
		result.compliance = compliance
	return {
		"scan_id": result.scan_id,
		"findings": [asdict(f) for f in result.findings],
		"summary": result.summary,
		"compliance": getattr(result, "compliance", {}),
	}

# =====================
# BACKGROUND SCAN JOB
# =====================
async def run_scan_job(
	scan_id: str,
	repo_url: str,
	branch: str,
	pr_id: Optional[int],
	scan_types: list[str],
	pat_token: Optional[str],
):
	try:
		update_scan_status(scan_id, status="running", progress=5, message="Connecting to Azure DevOps...")
		org, project, repo_name = parse_ado_url(repo_url)
		logger.info(f"Parsed ADO URL - Org: {org}, Project: {project}, Repo: {repo_name}")
		if not org:
			update_scan_status(
				scan_id,
				status="failed",
				message="Invalid Azure DevOps URL. Expected format: https://dev.azure.com/org/project/_git/repo"
			)
			return
		effective_pat = pat_token or os.getenv("ADO_PAT_TOKEN", "")
		logger.info(f"PAT token provided: {'Yes (from UI)' if pat_token else ('Yes (from env)' if effective_pat else 'No')}")
		config = ADOConfig(
			organization=org,
			project=project,
			pat_token=effective_pat,
		)
		if not config.is_configured:
			logger.warning("ADO not configured (no PAT token) - running in DEMO MODE")
			update_scan_status(scan_id, progress=10, message="Running in demo mode (no PAT token provided)...")
			await run_demo_scan(scan_id, repo_name, scan_types)
			return
		logger.info(f"Connecting to ADO: {config.base_url}/{project}/_git/{repo_name}")
		ado_service = ADOService(config)
		try:
			update_scan_status(scan_id, progress=10, message=f"Fetching files from {repo_name}...")
			if pr_id:
				logger.info(f"Fetching PR #{pr_id} files...")
				pr_info, files = await ado_service.fetch_pr_files_for_scan(repo_name, pr_id, project)
				if not pr_info:
					update_scan_status(scan_id, status="failed", message=f"Pull request #{pr_id} not found")
					return
				logger.info(f"PR has {len(pr_info.changed_files)} changed files")
			else:
				logger.info(f"Fetching all files from branch: {branch}")
				file_contents = await ado_service.fetch_files_for_scan(repo_name, branch=branch, project=project)
				files = {path: fc.content for path, fc in file_contents.items()}
				logger.info(f"Fetched {len(files)} files from repo")
			if not files:
				error_msg = "No files found to scan. Check repo access and PAT token permissions."
				logger.error(error_msg)
				update_scan_status(scan_id, status="failed", message=error_msg)
				return
			logger.info(f"Files to scan: {list(files.keys())[:10]}{'...' if len(files) > 10 else ''}")
			update_scan_status(
				scan_id,
				progress=30,
				message=f"Orchestrating agentic workflow for {len(files)} files..."
			)
			from intelliguard_agents import security_workflow
			old_pat = os.environ.get("ADO_PAT_TOKEN")
			if effective_pat:
				os.environ["ADO_PAT_TOKEN"] = effective_pat
			try:
				prompt = (
					f"Perform a full security assessment for repository {repo_name} "
					f"(repo_url={repo_url}, branch={branch}, pr_id={pr_id}) and return a JSON object with keys: "
					"repo_name, scan_id, files_scanned, findings (list), summary, risk_score, risk_level, compliance, test_suggestions, recommendations"
				)
				agent = security_workflow.create_intelliguard_workflow_agent()
				agent_output = await agent.run(prompt)
				try:
					if hasattr(agent_output, 'text'):
						agent_text = agent_output.text
					else:
						agent_text = str(agent_output)
					parsed = json.loads(agent_text)
				except Exception:
					parsed = {"agent_text": str(agent_output)}
				scan_result = parsed
				compliance_result = parsed.get("compliance", {}) if isinstance(parsed, dict) else {}
				test_suggestions = parsed.get("test_suggestions", {}) if isinstance(parsed, dict) else {}
				recommendations = parsed.get("recommendations", []) if isinstance(parsed, dict) else []
				risk_score = parsed.get("risk_score", 0) if isinstance(parsed, dict) else 0
			finally:
				if old_pat is None:
					os.environ.pop("ADO_PAT_TOKEN", None)
				else:
					os.environ["ADO_PAT_TOKEN"] = old_pat
			ai_analysis = None
			try:
				ai_analysis = await run_ai_analysis(
					files=files,
					findings=scan_result.findings,
					compliance=compliance_result,
					repo_name=repo_name,
				)
				if ai_analysis:
					logger.info("AI analysis completed successfully")
					if ai_analysis.get("recommendations"):
						recommendations.extend(ai_analysis["recommendations"])
			except Exception as e:
				logger.warning(f"AI analysis skipped (non-critical): {e}")
			if isinstance(scan_result, dict):
				scan_id_val = scan_result.get("scan_id") or scan_id
				timestamp_val = scan_result.get("timestamp")
				duration_val = scan_result.get("duration_seconds")
				findings_val = scan_result.get("findings", [])
				summary_val = scan_result.get("summary", {})
			else:
				scan_id_val = getattr(scan_result, "scan_id", scan_id)
				timestamp_val = getattr(scan_result, "timestamp", None)
				duration_val = getattr(scan_result, "duration_seconds", None)
				findings_val = [asdict(f) for f in getattr(scan_result, "findings", [])]
				summary_val = getattr(scan_result, "summary", {})
			ai_analysis_val = None
			if isinstance(scan_result, dict):
				ai_analysis_val = scan_result.get("ai_analysis") or scan_result.get("agent_text")
			result = {
				"repo_name": repo_name,
				"branch": branch,
				"pr_id": pr_id,
				"files_scanned": len(files),
				"scan_id": scan_id_val,
				"timestamp": timestamp_val,
				"duration_seconds": duration_val,
				"findings": findings_val,
				"summary": summary_val,
				"risk_score": risk_score,
				"risk_level": get_risk_level(risk_score),
				"compliance": compliance_result,
				"test_suggestions": test_suggestions,
				"recommendations": recommendations,
				"ai_analysis": ai_analysis_val,
			}
			update_scan_status(
				scan_id,
				status="completed",
				progress=100,
				message="Scan completed successfully",
				result=result,
				completed_at=datetime.now().isoformat(),
			)
		finally:
			await ado_service.close()
	except Exception as e:
		logger.exception(f"Scan job failed: {e}")
		update_scan_status(
			scan_id,
			status="failed",
			message=f"Scan failed: {str(e)}",
		)


# =============================================================================
# MAIN
# =============================================================================
def main():
	"""Run the developer portal."""
	import uvicorn
	# Best practice: Use 8080 as default for FastAPI apps in dev, allow override by env
	port = int(os.getenv("PORTAL_PORT", "8080"))
	host = os.getenv("PORTAL_HOST", "127.0.0.1")
	print("=" * 60)
	print("IntelliGuard 360 - Developer Portal")
	print("=" * 60)
	print(f"Portal URL: http://{host}:{port}")
	print(f"API Docs: http://{host}:{port}/docs")
	print("=" * 60)
	uvicorn.run("intelliguard_agents.portal:app", host=host, port=port, reload=False)


# Best practice: Only run uvicorn if executed directly, not as module
if __name__ == "__main__":
	main()
