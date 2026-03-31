# =====================
# HELPER FUNCTIONS
# =====================
async def run_ai_analysis(files, findings, compliance, repo_name):
	"""
	Run higher-level analysis on structured findings using agentic tools.

	This delegates to the analyze_findings @tool from intelliguard_agents.agentic_tools,
	which produces a structured recommendation object the UI can render.
	"""
	from intelliguard_agents.agentic_tools import analyze_findings
	import logging, json
	from dataclasses import asdict as _asdict

	logger = logging.getLogger("intelliguard_agents.portal")
	try:
		normalized_findings = []
		for f in findings or []:
			if isinstance(f, dict):
				normalized_findings.append(f)
			else:
				normalized_findings.append(_asdict(f))
		analysis_json = await analyze_findings(
			findings=normalized_findings,
			repo_name=repo_name,
		)
		analysis = json.loads(analysis_json)
		analysis["compliance_snapshot"] = compliance or {}
		return analysis
	except Exception as e:
		logger.warning(f"run_ai_analysis failed: {e}")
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
from pathlib import Path
from dataclasses import dataclass, asdict
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

# Import referenced classes and functions
from intelliguard_agents.services.ado_service import ADOService, ADOConfig, parse_ado_url
from intelliguard_agents.services.code_scanner import get_scanner, get_compliance_checker, ScanResult


# -----------------------------------------------------------------------------
# FastAPI app setup
# -----------------------------------------------------------------------------
logger = logging.getLogger("intelliguard_agents.portal")
logging.basicConfig(level=logging.INFO)

app = FastAPI()
app.add_middleware(
	CORSMiddleware,
	allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"],
	allow_credentials=True,
	allow_methods=["*"],
	allow_headers=["*"],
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


class FixIdeasRequest(BaseModel):
	repo_name: Optional[str] = None
	findings: list[dict]


class FixIdeaRequest(BaseModel):
	repo_name: Optional[str] = None
	finding: dict
	code_context: Optional[str] = ""
	repo_url: Optional[str] = None
	branch: Optional[str] = "main"
	pat_token: Optional[str] = None
	related_findings: Optional[list[dict]] = None


def _sanitize_ai_fix_text(value: str) -> str:
	"""Remove command-like/noisy output from LLM fix fields."""
	if not value:
		return value
	lines = str(value).splitlines()
	filtered: list[str] = []
	for ln in lines:
		s = ln.strip()
		if not s:
			continue
		lower = s.lower()
		if lower.startswith(("pip ", "python ", "npm ", "curl ", "git ", "$ ", "powershell ")):
			continue
		filtered.append(s)
	return " ".join(filtered)[:600]


def _grounding_overlap(source: str, target: str) -> int:
	"""Return overlap count of meaningful identifiers between source and target."""
	import re as _re
	stop = {
		"the", "and", "for", "with", "from", "into", "that", "this", "true", "false",
		"none", "return", "class", "def", "if", "else", "try", "except", "while",
	}
	src_tokens = {
		t.lower() for t in _re.findall(r"[A-Za-z_][A-Za-z0-9_]*", source or "")
		if len(t) > 2 and t.lower() not in stop
	}
	tgt_tokens = {
		t.lower() for t in _re.findall(r"[A-Za-z_][A-Za-z0-9_]*", target or "")
		if len(t) > 2 and t.lower() not in stop
	}
	return len(src_tokens.intersection(tgt_tokens))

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


@app.post("/api/scan/agentic")
async def start_agentic_scan(request: ScanRequest, background_tasks: BackgroundTasks):
	"""
	Start a full MAF/agentic scan using the IntelliGuard workflow agent.

	This path delegates orchestration to the multi-agent workflow defined in
	intelliguard_agents.security_workflow and expects a structured JSON
	report as defined in prompts/scan_prompt.md.
	"""
	import uuid
	scan_id = f"scan_agentic_{uuid.uuid4().hex[:8]}"
	_scan_jobs[scan_id] = ScanStatus(
		scan_id=scan_id,
		status="pending",
		progress=0,
		message="Initializing agentic scan...",
		started_at=datetime.now().isoformat(),
	)
	background_tasks.add_task(
		run_agentic_scan_job,
		scan_id,
		request.repo_url,
		request.branch,
		request.pr_id,
		request.pat_token,
	)
	return {"scan_id": scan_id, "status": "pending", "mode": "agentic"}


@app.post("/api/scan/agentic/v2")
async def start_agentic_scan_v2(request: ScanRequest, background_tasks: BackgroundTasks):
	"""
	Start the v2 multi-agent workflow stored in intelliguard_agents/v2.
	"""
	import uuid
	scan_id = f"scan_agentic_v2_{uuid.uuid4().hex[:8]}"
	_scan_jobs[scan_id] = ScanStatus(
		scan_id=scan_id,
		status="pending",
		progress=0,
		message="Initializing v2 agentic scan...",
		started_at=datetime.now().isoformat(),
	)
	background_tasks.add_task(
		run_agentic_v2_scan_job,
		scan_id,
		request.repo_url,
		request.branch,
		request.pr_id,
		request.pat_token,
	)
	return {"scan_id": scan_id, "status": "pending", "mode": "agentic-v2"}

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


@app.post("/api/fix-ideas")
async def generate_fix_ideas(request: FixIdeasRequest):
	"""
	Generate actionable fix ideas for findings.
	Uses AI analysis output plus finding-level remediation hints.
	"""
	from intelliguard_agents.agentic_tools import analyze_findings
	import json as _json

	findings = request.findings or []
	repo_name = request.repo_name or "repository"
	analysis = {}
	try:
		analysis_raw = await analyze_findings(findings=findings, repo_name=repo_name)
		analysis = _json.loads(analysis_raw)
	except Exception:
		analysis = {}

	global_reco = analysis.get("recommendation") or "Prioritize high-impact issues and validate fixes with tests."
	ideas = []
	for idx, f in enumerate(findings):
		path = f.get("file") or f.get("path") or "unknown"
		line = f.get("line") or f.get("start_line")
		msg = f.get("message") or f.get("title") or "Security finding"
		sev = str(f.get("severity") or "low").lower()
		suggestion = (
			f.get("fix")
			or f.get("fix_suggestion")
			or f.get("remediation")
			or f.get("recommendation")
			or f"Review and remediate this {sev} issue by applying secure coding controls."
		)
		ideas.append({
			"id": f"{path}:{line or 0}:{msg}",
			"title": msg,
			"severity": sev,
			"location": f"{path}:{line}" if line else path,
			"suggested_fix": suggestion,
			"reasoning": global_reco,
			"priority": "P1" if sev in ("critical", "high") else "P2" if sev == "medium" else "P3",
			"index": idx,
		})

	return {"status": "success", "count": len(ideas), "ideas": ideas, "summary_recommendation": global_reco}


@app.post("/api/fix-idea")
async def generate_fix_idea(request: FixIdeaRequest):
	"""
	Generate a targeted fix idea for one specific finding.
	Uses finding details + code context for focused reasoning.
	"""
	from intelliguard_agents.security_workflow import generate_fix
	from intelliguard_agents.agentic_tools import analyze_findings
	from intelliguard_agents.services.ado_service import ADOService, ADOConfig, parse_ado_url
	import json as _json

	repo_name = request.repo_name or "repository"
	finding = request.finding or {}
	code_context = request.code_context or finding.get("code_snippet") or ""
	snippet = code_context if isinstance(code_context, str) else ""
	sev = str(finding.get("severity") or "low").lower()
	message = str(finding.get("message") or finding.get("title") or "Security finding")
	cwe = str(finding.get("cwe_id") or "").upper()

	try:
		fix_raw = generate_fix(finding=finding, code_context=code_context)
		if hasattr(fix_raw, "__await__"):
			fix_raw = await fix_raw
		fix_data = _json.loads(fix_raw) if isinstance(fix_raw, str) else (fix_raw or {})
	except Exception:
		fix_data = {}

	suggested_fix = (
		fix_data.get("recommendation")
		or finding.get("fix")
		or finding.get("fix_suggestion")
		or finding.get("remediation")
		or "Apply secure coding remediation and verify with regression tests."
	)
	reasoning = f"{sev.upper()} issue in {repo_name}; fix the vulnerable code path and validate with a focused regression test."
	priority = "P1" if sev in ("critical", "high") else "P2" if sev == "medium" else "P3"
	path = finding.get("file") or finding.get("path") or "unknown"
	line = finding.get("line") or finding.get("start_line")
	path_lower = str(path).lower()
	is_test_context = any(token in path_lower for token in ["/test", "\\test", "/tests/", "\\tests\\", "test_", "_test"])
	original_snippet = snippet
	single_analysis = {}
	try:
		single_raw = await analyze_findings(findings=[finding], repo_name=repo_name)
		single_analysis = _json.loads(single_raw) if isinstance(single_raw, str) else {}
	except Exception:
		single_analysis = {}

	# Enrich context with repository source window when repo info is available.
	repo_window = ""
	related_findings = request.related_findings or []
	try:
		repo_url = request.repo_url or ""
		if repo_url and path and path != "unknown":
			org, project, repo_from_url = parse_ado_url(repo_url)
			effective_pat = request.pat_token or os.getenv("ADO_PAT_TOKEN", "")
			if org and project and repo_from_url and effective_pat:
				ado = ADOService(ADOConfig(organization=org, project=project, pat_token=effective_pat))
				try:
					raw_path = str(path).split(":", 1)[0].replace("\\", "/").strip()
					candidate_paths = [raw_path]
					if raw_path.startswith("/"):
						candidate_paths.append(raw_path[1:])
					file_map = await ado.fetch_files_for_scan(
						repo_name=repo_from_url,
						file_paths=list(dict.fromkeys(candidate_paths)),
						branch=request.branch or "main",
						project=project,
					)
					fc = None
					for key in candidate_paths:
						if key in file_map:
							fc = file_map[key]
							break
					if fc and getattr(fc, "content", None):
						lines = fc.content.splitlines()
						line_no = int(line) if isinstance(line, int) or (isinstance(line, str) and str(line).isdigit()) else 1
						start = max(1, line_no - 20)
						end = min(len(lines), line_no + 20)
						window = "\n".join(f"{idx+1}: {lines[idx]}" for idx in range(start - 1, end))
						repo_window = window[:5000]
				finally:
					await ado.close()
	except Exception as e:
		logger.warning(f"Unable to enrich fix context from repository source: {e}")

	related_text = ""
	if related_findings:
		related_lines = []
		for rf in related_findings[:5]:
			related_lines.append(
				f"- {rf.get('severity', 'low')} {rf.get('message', 'finding')} @ {rf.get('file', 'unknown')}:{rf.get('line', 0)}"
			)
		related_text = "\n".join(related_lines)

	enriched_context = "\n\n".join(
		section for section in [
			("SNIPPET:\n" + snippet) if snippet else "",
			("SOURCE_WINDOW:\n" + repo_window) if repo_window else "",
			("RELATED_FINDINGS:\n" + related_text) if related_text else "",
		] if section
	)
	if enriched_context:
		code_context = enriched_context
		snippet = enriched_context
		snippet_lower = snippet.lower()

	def _assess_fix_quality(idea_payload: dict, snippet_text: str) -> tuple[int, str]:
		"""Return (quality_score, confidence_label) for UI trust signal."""
		after = str(idea_payload.get("after_example") or "").strip()
		after_lower = after.lower()
		if not after or "(apply fix based on steps above)" in after_lower:
			return 12, "low"
		text = " ".join([
			str(idea_payload.get("suggested_fix") or ""),
			str(idea_payload.get("reasoning") or ""),
			after,
		]).strip()
		if not text:
			return 0, "low"
		if not snippet_text:
			return 55, "medium"
		overlap = _grounding_overlap(snippet_text, text)
		if overlap >= 6:
			return 90, "high"
		if overlap >= 3:
			return 72, "medium"
		return 38, "low"

	def _decorate_idea(idea_payload: dict, source: str) -> dict:
		score, confidence = _assess_fix_quality(idea_payload, original_snippet or snippet)
		idea_payload["quality_score"] = score
		idea_payload["confidence"] = confidence
		idea_payload["generation_source"] = source
		idea_payload["grounded_to_snippet"] = bool((original_snippet or snippet) and _grounding_overlap(
			original_snippet or snippet,
			f"{idea_payload.get('suggested_fix', '')} {idea_payload.get('after_example', '')}",
		) > 0)
		return idea_payload

	# Prompt-driven AI remediation (with deterministic fallback below).
	prompt_path = Path(__file__).resolve().parent.parent / "prompts" / "fix_idea_prompt.md"
	prompt_template = ""
	try:
		prompt_template = prompt_path.read_text(encoding="utf-8")
	except Exception:
		prompt_template = "Generate a concise JSON fix plan for this finding."

	ai_idea = None
	try:
		azure_endpoint = os.getenv("AZURE_OPENAI_ENDPOINT", "")
		azure_deployment = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4.1")
		azure_api_key = os.getenv("AZURE_API_KEY", "")
		if azure_endpoint and azure_api_key:
			from openai import AsyncOpenAI
			client = AsyncOpenAI(
				api_key=azure_api_key,
				base_url=azure_endpoint,
			)
			user_payload = {
				"repo_name": repo_name,
				"finding": finding,
				"code_context": code_context,
			}
			resp = await client.responses.create(
				model=azure_deployment,
				temperature=0.2,
				input=[
					{"role": "system", "content": prompt_template},
					{"role": "user", "content": _json.dumps(user_payload)},
				],
			)
			raw = getattr(resp, "output_text", "") or ""
			if raw:
				try:
					ai_idea = _json.loads(raw)
				except Exception:
					# Try extracting JSON block if model wrapped text.
					start = raw.find("{")
					end = raw.rfind("}")
					if start != -1 and end != -1 and end > start:
						ai_idea = _json.loads(raw[start:end + 1])
	except Exception as e:
		logger.warning(f"AI fix prompt execution failed, using fallback: {e}")

	def _ai_output_trustworthy(payload: dict, snippet_text: str, finding_message: str, is_test_file: bool) -> bool:
		if not isinstance(payload, dict):
			return False
		suggested = str(payload.get("suggested_fix") or "")
		reason = str(payload.get("reasoning") or "")
		before = str(payload.get("before_example") or "")
		after = str(payload.get("after_example") or "")
		if not (suggested or after):
			return False
		if not after or "(apply fix based on steps above)" in after.lower():
			return False
		combined = f"{suggested} {reason} {after}"
		combined_lower = combined.lower()
		sn_lower = (snippet_text or "").lower()
		msg_lower_local = (finding_message or "").lower()
		# Prevent obviously mismatched domains.
		if ("saveastable(" in sn_lower or ".write.format(" in sn_lower) and ("cursor.execute" in combined_lower or "log_json" in combined_lower):
			return False
		if is_test_file and "assert" in sn_lower and ("parameterized quer" in combined_lower or "sql injection" in combined_lower):
			return False
		# Require minimum grounding for non-empty snippets.
		if snippet_text:
			if _grounding_overlap(snippet_text, combined) < 2:
				return False
		# If message says SQLi but snippet has no SQL signal, answer should acknowledge probable mismatch.
		sql_signals_local = ["select ", "insert ", "update ", "delete ", ".execute(", "spark.sql("]
		has_sql_signal_local = any(s in sn_lower for s in sql_signals_local)
		if ("sql" in msg_lower_local or "cwe-89" in msg_lower_local) and not has_sql_signal_local:
			if "false positive" not in combined_lower and "upstream" not in combined_lower and "sink" not in combined_lower:
				return False
		return True

	# LLM-first path: use model output only when it is grounded and trustworthy.
	if isinstance(ai_idea, dict) and (
		ai_idea.get("suggested_fix") or ai_idea.get("fix_steps") or ai_idea.get("after_example")
	):
		if not _ai_output_trustworthy(ai_idea, snippet, message, is_test_context):
			ai_idea = None
		else:
			idea = {
				"id": f"{path}:{line or 0}:{message}",
				"title": message,
				"severity": sev,
				"priority": ai_idea.get("priority", priority),
				"location": f"{path}:{line}" if line else path,
				"suggested_fix": _sanitize_ai_fix_text(ai_idea.get("suggested_fix", "")),
				"reasoning": _sanitize_ai_fix_text(ai_idea.get("reasoning", "")),
				"fix_steps": [
					_sanitize_ai_fix_text(step)
					for step in (ai_idea.get("fix_steps") or [])
					if _sanitize_ai_fix_text(step)
				][:4],
				"before_example": (ai_idea.get("before_example") or snippet or "")[:320],
				"after_example": (ai_idea.get("after_example") or "")[:320],
				"auto_fixable": bool(fix_data.get("auto_fixable", sev in ("low", "medium"))),
			}
			# Ensure rationale references this finding context.
			if not idea["reasoning"]:
				idea["reasoning"] = (
					f"Finding '{message}' at {idea['location']} requires targeted remediation in this code path."
				)
			return {"status": "success", "idea": _decorate_idea(idea, "llm_grounded")}

	msg_lower = message.lower()
	snippet_lower = snippet.lower()
	sql_signals = [
		"select ", "insert ", "update ", "delete ", "cursor.execute", ".execute(",
		"query =", "from ", "where ", "join ",
	]
	has_sql_signal = any(s in snippet_lower for s in sql_signals)
	steps = ["Apply the patch in the reported file and rerun scan for this finding."]
	before_example = snippet[:220] if snippet else ""
	after_example = ""

	is_spark_sql = "spark.sql(" in snippet_lower
	is_delta_write = ".write.format(" in snippet_lower and "saveastable(" in snippet_lower
	is_dynamic_compile = any(tok in msg_lower for tok in ["dynamic code compilation", "dynamic compilation", "code injection"]) or "cwe-94" in cwe.lower()

	if ("sql" in msg_lower or "CWE-89" in cwe) and has_sql_signal:
		import re as _re
		# Try snippet-aware conversion before generic template.
		after_from_snippet = ""
		sn = snippet.strip()
		# Pattern: "...".format(var)
		fmt_match = _re.search(r"(?P<q>['\"])(?P<sql>.+?)(?P=q)\.format\((?P<args>.+)\)", sn)
		if fmt_match:
			sql_txt = fmt_match.group("sql")
			args_txt = fmt_match.group("args").strip()
			sql_txt = _re.sub(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}", "%s", sql_txt)
			after_from_snippet = (
				f"query = \"{sql_txt}\"\n"
				f"cursor.execute(query, ({args_txt},))"
			)
		# Pattern: " ... %s " % var or % (a,b)
		percent_match = _re.search(r"(?P<q>['\"])(?P<sql>.+?)(?P=q)\s*%\s*(?P<args>.+)$", sn)
		if not after_from_snippet and percent_match:
			sql_txt = percent_match.group("sql")
			args_txt = percent_match.group("args").strip()
			after_from_snippet = (
				f"query = \"{sql_txt}\"\n"
				f"cursor.execute(query, {args_txt})"
			)
		# Pattern: f"...{var}..."
		if not after_from_snippet and sn.startswith(("f'", 'f"', "F'", 'F"')):
			sql_no_f = sn[1:]
			sql_no_f = _re.sub(r"\{[^}]+\}", "%s", sql_no_f)
			after_from_snippet = (
				f"query = {sql_no_f}\n"
				"cursor.execute(query, (...,))  # map placeholders to variables"
			)

		# Spark SQL specific remediation should stay in Spark patterns (no cursor templates).
		if is_spark_sql:
			after_from_snippet = (
				"# Prefer DataFrame API or validated allow-list before constructing SQL text\n"
				"safe_table = 'issue_raw'  # from allow-list, not direct user input\n"
				"api_row = spark.table(f\"{catalog_name}.reference.url_config\") \\\n"
				"    .where(F.col(\"target_table\") == safe_table) \\\n"
				"    .select(\"api_url\") \\\n"
				"    .first()"
			)

		steps = [
			"Replace string-formatted SQL with parameterized query placeholders.",
			"Pass user input as query parameters, never concatenate into SQL text.",
			"Add a unit test for malicious input (e.g., '1 OR 1=1').",
		]
		if is_spark_sql:
			steps = [
				"Avoid f-string SQL construction in spark.sql when values can be influenced externally.",
				"Use DataFrame API filters and an allow-list for table/identifier values.",
				"Validate date/table inputs before query execution and add a negative payload test.",
			]
			suggested_fix = (
				"Use Spark DataFrame API with validated inputs instead of dynamic spark.sql string composition."
			)
			reasoning = (
				f"{sev.upper()} SQL-injection pattern in Spark query path; use validated DataFrame operations "
				"to reduce injection surface."
			)
		after_example = after_from_snippet or (
			"query = 'SELECT * FROM table WHERE route_id = %s'\n"
			"cursor.execute(query, (route_id,))"
		)
	elif ("sql" in msg_lower or "CWE-89" in cwe) and not has_sql_signal:
		# Finding headline suggests SQLi but snippet does not show SQL usage.
		# Give an evidence-aware response instead of a generic SQL example.
		steps = [
			"Validate whether this line is the real injection point (likely not if no SQL execution is present).",
			"Trace where this value is consumed; patch the actual DB execution line with parameters.",
			"If this is a false positive, add rule suppression with justification and keep monitoring.",
		]
		suggested_fix = (
			"This snippet does not appear to execute SQL directly. Fix the actual query-execution line by "
			"using parameterized statements, and suppress this finding if confirmed false positive."
		)
		reasoning = (
			f"{sev.upper()} label detected, but the provided code context lacks SQL execution markers; "
			"remediation should target the real dataflow sink."
		)
		after_example = (
			"# Keep this line unchanged if it is not the SQL execution sink.\n"
			"# Apply remediation where dynamic SQL is built/executed downstream."
		)
	elif "secret" in msg_lower or "password" in msg_lower or "token" in msg_lower or "CWE-798" in cwe:
		steps = [
			"Remove hardcoded credential from source immediately.",
			"Load the value from environment variable or key vault.",
			"Rotate the exposed credential and invalidate old tokens.",
		]
		after_example = "api_key = os.getenv('API_KEY')  # or fetch from secret manager"
	elif "eval" in msg_lower or "exec" in msg_lower or "CWE-95" in cwe:
		steps = [
			"Remove dynamic code execution call.",
			"If parsing literals, use safe parser (e.g., ast.literal_eval).",
			"Validate input schema before processing.",
		]
		after_example = "safe_data = ast.literal_eval(value)  # when value is trusted literal format"
	elif is_dynamic_compile:
		import re as _re
		# Try to find the actual sink line in the source window.
		sink_line = ""
		for ln in (repo_window or "").splitlines():
			ln_lower = ln.lower()
			if any(t in ln_lower for t in ["eval(", "exec(", "compile("]) and "re.compile(" not in ln_lower:
				sink_line = ln
				break
		if sink_line:
			sink_code = sink_line.split(":", 1)[1].strip() if ":" in sink_line else sink_line.strip()
			steps = [
				"Replace dynamic code execution with allow-listed function dispatch.",
				"Parse structured inputs safely (e.g., JSON / ast.literal_eval for literals only).",
				"Add a regression test proving payload cannot trigger code execution.",
			]
			suggested_fix = (
				"Remove runtime dynamic code execution and use explicit allow-listed handlers for supported operations."
			)
			reasoning = (
				"Dynamic code execution sink detected in context; this can enable arbitrary code execution from crafted input."
			)
			after_example = (
				f"# Before sink\n{sink_code}\n\n"
				"# After (allow-listed dispatch)\n"
				"allowed_ops = {'sum': op_sum, 'avg': op_avg}\n"
				"handler = allowed_ops.get(op_name)\n"
				"if not handler:\n"
				"    raise ValueError('Unsupported operation')\n"
				"result = handler(payload)"
			)
		else:
			# No real sink observed (example: regex pattern definition). Treat as likely mismatch.
			steps = [
				"Confirm whether the flagged line is only a pattern definition (e.g., re.compile) and not executable sink.",
				"Trace where user-controlled data is passed to eval/exec/compile and patch that call site.",
				"If no executable sink exists, suppress this finding with justification and keep monitoring rule quality.",
			]
			suggested_fix = (
				"The reported line appears to define a pattern, not execute dynamic code. Patch the real execution sink instead."
			)
			reasoning = (
				"Finding headline indicates dynamic compilation, but context does not show executable sink at this line."
			)
			after_example = (
				"# Keep pattern definition if used for detection only\n"
				"SQLI_PATTERN = re.compile(r\"...\", re.IGNORECASE)\n"
				"# Patch only at actual sink: remove eval/exec/compile on untrusted input"
			)
	elif "innerhtml" in msg_lower or "xss" in msg_lower or "CWE-79" in cwe:
		steps = [
			"Avoid writing raw user-controlled HTML to DOM.",
			"Use textContent or sanitize input before rendering.",
			"Add tests for script injection payloads.",
		]
		after_example = "element.textContent = userInput  # safer than innerHTML"
	elif "verify=false" in msg_lower or "certificate" in msg_lower or "CWE-295" in cwe:
		steps = [
			"Enable TLS certificate verification in HTTP client.",
			"Pin trusted CA/certificate if needed for internal endpoints.",
			"Fail request on certificate validation errors.",
		]
		after_example = "requests.get(url, timeout=10, verify=True)"
	elif "public access" in msg_lower or "0.0.0.0/0" in msg_lower:
		steps = [
			"Restrict ingress rules to approved CIDR ranges only.",
			"Disable public exposure for sensitive resources.",
			"Re-run IaC scan and terraform plan validation.",
		]
		after_example = 'cidr_blocks = ["10.0.0.0/16"]'

	# Additional sanity: Delta writes are often false positives for SQL injection rule.
	if is_delta_write and ("sql" in msg_lower or "CWE-89" in cwe):
		suggested_fix = (
			"This appears to be a Delta write path, not direct SQL execution. "
			"Validate upstream query construction and keep this sink if inputs are trusted."
		)
		reasoning = (
			"Delta write operation detected; treat this finding as potential upstream-dataflow issue "
			"rather than sink-level SQL injection."
		)
		steps = [
			"Trace the DataFrame lineage to the query/string-construction source.",
			"Patch dynamic SQL construction upstream (if present) with validation/allow-list.",
			"Keep saveAsTable write path unchanged unless sink-specific risk is proven.",
		]
		after_example = (
			"delta_df.write.format(\"delta\") \\\n"
			"    .option(\"mergeSchema\", \"true\") \\\n"
			"    .mode(\"append\") \\\n"
			"    .saveAsTable(f\"{catalog_name}.bronze.issue_raw_data\")"
		)

	# Context sanity override:
	# Many pattern rules can over-flag assertions in unit tests.
	if is_test_context and "assert" in snippet_lower and (
		"use of assert for validation" in msg_lower or "assert for validation" in msg_lower
	):
		suggested_fix = (
			"This appears to be a unit-test assertion, not runtime input validation. "
			"Treat as likely false positive unless the same assert pattern appears in production code."
		)
		reasoning = (
			"Test-file context detected with assertion-based checks; assertions are expected in tests."
		)
		steps = [
			"Confirm this file is test-only and not imported into production runtime path.",
			"Search for similar assert usage in non-test code and remediate only those locations.",
			"If confirmed false positive, suppress this finding with documented justification.",
		]
		after_example = (
			"assert log_dict['level'] == 'INFO'  # valid unit-test assertion\n"
			"# No production fix required unless assert is used in runtime code."
		)

	idea = {
		"id": f"{path}:{line or 0}:{message}",
		"title": message,
		"severity": sev,
		"priority": (ai_idea or {}).get("priority", priority),
		"location": f"{path}:{line}" if line else path,
		"suggested_fix": (ai_idea or {}).get("suggested_fix", suggested_fix),
		"reasoning": (ai_idea or {}).get("reasoning", reasoning),
		"fix_steps": (ai_idea or {}).get("fix_steps", steps),
		"before_example": (ai_idea or {}).get("before_example", before_example),
		"after_example": (ai_idea or {}).get("after_example", after_example),
		"auto_fixable": bool(fix_data.get("auto_fixable", sev in ("low", "medium"))),
	}

	# Final quality pass: keep answer specific and concise.
	idea["suggested_fix"] = _sanitize_ai_fix_text(idea.get("suggested_fix", ""))
	idea["reasoning"] = _sanitize_ai_fix_text(
		f"{idea.get('reasoning', '')} (finding: {message}, location: {idea['location']})"
	)
	idea["fix_steps"] = [
		_sanitize_ai_fix_text(step) for step in (idea.get("fix_steps") or [])
		if _sanitize_ai_fix_text(step)
	][:4]
	idea["before_example"] = (idea.get("before_example") or before_example)[:320]
	idea["after_example"] = (idea.get("after_example") or after_example)[:320]
	if not idea["after_example"] or "(apply fix based on steps above)" in idea["after_example"].lower():
		idea["after_example"] = (
			"# Unable to produce reliable patch for this exact line.\n"
			"# Patch at the real vulnerability sink with allow-list validation and add a regression test."
		)
	# If available, include single-finding analysis as context in reasoning.
	analysis_reco = _sanitize_ai_fix_text(str(single_analysis.get("recommendation") or ""))
	if analysis_reco and analysis_reco.lower() not in idea["reasoning"].lower():
		idea["reasoning"] = f"{idea['reasoning']} {analysis_reco}"

	# Grounding guardrail: if generated fix does not reference finding context, downgrade to context-safe guidance.
	grounding_text = f"{idea.get('suggested_fix', '')} {idea.get('after_example', '')}"
	if snippet and _grounding_overlap(snippet, grounding_text) == 0:
		idea["suggested_fix"] = (
			"Unable to confidently produce a snippet-level patch from this context. "
			"Trace this variable to its security sink and patch at that location."
		)
		idea["reasoning"] = (
			f"Low context grounding detected for finding at {idea['location']}; "
			"providing safe remediation guidance instead of speculative patch."
		)
		idea["fix_steps"] = [
			"Locate where this value is consumed in security-sensitive operations.",
			"Apply the remediation at the sink (DB query, command execution, template render, etc.).",
			"Add regression test proving exploit payload is neutralized.",
		]
		idea["before_example"] = snippet[:320]
		idea["after_example"] = (
			"# Patch at real sink location:\n"
			"# - parameterize SQL / sanitize output / validate command args as applicable\n"
			"# - keep this line unchanged if it is not the vulnerability sink"
		)

	# Strict context override for Delta write operations:
	# never emit cursor/logging templates for saveAsTable findings.
	if "saveastable(" in snippet_lower and ".write.format(" in snippet_lower:
		idea["suggested_fix"] = (
			"This line is a Delta write sink, not a direct SQL execution string. "
			"Validate and sanitize upstream SQL/dataframe inputs before this write."
		)
		idea["reasoning"] = (
			f"Delta write context detected at {idea['location']}; remediation should target upstream query/dataflow, "
			"not replace saveAsTable with DB cursor logic."
		)
		idea["fix_steps"] = [
			"Trace `delta_df` lineage to the upstream query/transform where dynamic input is introduced.",
			"Patch upstream SQL construction with validated allow-lists or DataFrame API filters.",
			"Keep this saveAsTable sink unless a sink-level permission/storage issue is found.",
		]
		idea["before_example"] = snippet[:320] if snippet else idea.get("before_example", "")
		idea["after_example"] = (
			"# Keep Delta write sink unchanged; patch upstream source\n"
			"validated_df = source_df.filter(F.col('target_table').isin(ALLOWED_TABLES))\n"
			"validated_df.write.format(\"delta\").mode(\"append\").saveAsTable(f\"{catalog_name}.bronze.issue_raw_data\")"
		)

	return {
		"status": "success",
		"idea": _decorate_idea(idea, "deterministic_fallback"),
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
				message=f"Running static analysis on {len(files)} files..."
			)
			# Run core scanners directly to build a structured security report
			scanner = get_scanner()
			scan_result = await scanner.scan_code(files, scan_types=scan_types or ["sast", "secrets", "iac"])

			compliance_result = {}
			if scan_types and "compliance" in scan_types:
				update_scan_status(scan_id, progress=50, message="Running compliance checks...")
				compliance_checker = get_compliance_checker()
				compliance_result = await compliance_checker.check_compliance(files)

			update_scan_status(scan_id, progress=70, message="Generating unit test suggestions...")
			from intelliguard_agents.services.code_scanner import get_test_generator
			test_generator = get_test_generator()
			test_suggestions = await test_generator.analyze_and_suggest_tests(files)

			# Simple risk score based on severity distribution
			critical = scan_result.critical_count
			high = scan_result.high_count
			medium = scan_result.medium_count
			low = scan_result.low_count
			risk_score = min(
				100,
				critical * 25 + high * 10 + medium * 5 + low * 1,
			)
			recommendations: list = []

			ai_analysis = None
			try:
				findings_for_ai = [asdict(f) for f in scan_result.findings]
				ai_analysis = await run_ai_analysis(
					files=files,
					findings=findings_for_ai,
					compliance=compliance_result,
					repo_name=repo_name,
				)
				if ai_analysis:
					logger.info("AI analysis completed successfully")
					if ai_analysis.get("recommendations"):
						recommendations.extend(ai_analysis["recommendations"])
			except Exception as e:
				logger.warning(f"AI analysis skipped (non-critical): {e}")

			scan_id_val = scan_result.scan_id or scan_id
			timestamp_val = scan_result.timestamp
			duration_val = scan_result.duration_seconds
			findings_val = [asdict(f) for f in scan_result.findings]
			summary_val = scan_result.summary
			ai_analysis_val = ai_analysis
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


async def run_agentic_scan_job(
	scan_id: str,
	repo_url: str,
	branch: str,
	pr_id: Optional[int],
	pat_token: Optional[str],
):
	"""
	Background job that runs the full MAF agentic workflow instead of direct scanners.

	It uses the IntelliGuard360 workflow agent (security_workflow.run_workflow) which
	in turn orchestrates fetch_repo_files, sast_scan, secret_scan, iac_scan, and
	compliance_check via tools, returning a structured JSON report.
	"""
	from intelliguard_agents.v2.workflow import run_v2_workflow

	try:
		update_scan_status(
			scan_id,
			status="running",
			progress=5,
			message="Starting IntelliGuard agentic workflow (unified v2 engine)...",
		)

		update_scan_status(
			scan_id,
			progress=20,
			message="Running router + specialized agents...",
		)

		payload = await run_v2_workflow(
			repo_url=repo_url,
			branch=branch or "main",
			pr_id=pr_id,
			pat_token=pat_token,
		)

		repo_name = payload.get("repo_name") or repo_url
		agent_scan_id = payload.get("scan_id") or scan_id
		files_scanned = payload.get("files_scanned") or 0
		findings = payload.get("findings") or []
		summary = payload.get("summary") or {}
		risk_score = int(payload.get("risk_score") or 0)
		risk_level = str(payload.get("risk_level") or get_risk_level(risk_score)).lower()
		compliance = payload.get("compliance") or {}
		test_suggestions = payload.get("test_suggestions") or []
		recommendations = payload.get("recommendations") or []
		deployment_decision = str(payload.get("deployment_decision") or "WARN").lower()
		agent_trace = payload.get("agent_trace") or {
			"mode": "agentic",
			"payload_parsed": True,
			"deployment_decision": deployment_decision,
			"steps": [
				{
					"agent": "ScannerAgent",
					"activity": "Repository fetch and deterministic backend static security scan execution.",
					"tools_called": ["fetch_repo_files", "sast_scan", "secret_scan", "iac_scan"],
				},
				{
					"agent": "ComplianceAgent",
					"activity": "Compliance policy checks and framework mapping from scan context.",
					"tools_called": ["compliance_check"],
				},
				{
					"agent": "ReviewerAgent",
					"activity": "Detailed reasoning over structured findings and deployment decision synthesis.",
					"tools_called": [],
				},
			],
		}

		ai_analysis = {
			"repository": repo_name,
			"total_findings": len(findings),
			"pipeline_gate": {
				"block": "block",
				"warn": "warn",
				"pass": "approve",
			}.get(deployment_decision, "warn"),
			"recommendation": f"Agentic workflow decision: {deployment_decision.upper()} for deployment.",
			"raw_agentic_payload": payload,
			"agent_trace": agent_trace,
		}

		result = {
			"repo_name": repo_name,
			"branch": branch,
			"pr_id": pr_id,
			"files_scanned": files_scanned,
			"scan_id": agent_scan_id,
			"timestamp": datetime.now().isoformat(),
			"duration_seconds": None,
			"findings": findings,
			"summary": summary,
			"risk_score": risk_score,
			"risk_level": risk_level,
			"compliance": compliance,
			"test_suggestions": test_suggestions,
			"recommendations": recommendations,
			"ai_analysis": ai_analysis,
			"agent_trace": agent_trace,
			"agent_results": payload.get("agent_results", {}),
			"agent_scorecard": payload.get("agent_scorecard", {}),
			"overall_score": payload.get("overall_score", 0),
			"deployment_decision": payload.get("deployment_decision", deployment_decision.upper()),
		}

		update_scan_status(
			scan_id,
			status="completed",
			progress=100,
			message="Agentic scan completed successfully",
			result=result,
			completed_at=datetime.now().isoformat(),
		)

	except Exception as e:
		logger.exception(f"Agentic scan job failed: {e}")
		update_scan_status(
			scan_id,
			status="failed",
			message=f"Agentic scan failed: {str(e)}",
		)


async def run_agentic_v2_scan_job(
	scan_id: str,
	repo_url: str,
	branch: str,
	pr_id: Optional[int],
	pat_token: Optional[str],
):
	from intelliguard_agents.v2.workflow import run_v2_workflow
	try:
		update_scan_status(
			scan_id,
			status="running",
			progress=10,
			message="Running v2 router + specialized agents...",
		)

		payload = await run_v2_workflow(
			repo_url=repo_url,
			branch=branch or "main",
			pr_id=pr_id,
			pat_token=pat_token,
		)

		result = {
			"repo_name": payload.get("repo_name"),
			"branch": payload.get("branch", branch),
			"pr_id": payload.get("pr_id", pr_id),
			"files_scanned": payload.get("files_scanned", 0),
			"scan_id": payload.get("scan_id", scan_id),
			"timestamp": payload.get("timestamp", datetime.now().isoformat()),
			"duration_seconds": payload.get("duration_seconds"),
			"findings": payload.get("findings", []),
			"summary": payload.get("summary", {}),
			"risk_score": payload.get("risk_score", 0),
			"risk_level": str(payload.get("risk_level", "low")).lower(),
			"compliance": payload.get("compliance", {}),
			"test_suggestions": payload.get("test_suggestions", []),
			"recommendations": payload.get("recommendations", []),
			"ai_analysis": payload.get("ai_analysis", {}),
			"agent_trace": payload.get("agent_trace", {}),
			"agent_results": payload.get("agent_results", {}),
			"overall_score": payload.get("overall_score", 0),
			"deployment_decision": payload.get("deployment_decision", "WARN"),
		}

		update_scan_status(
			scan_id,
			status="completed",
			progress=100,
			message="Agentic v2 scan completed successfully",
			result=result,
			completed_at=datetime.now().isoformat(),
		)
	except Exception as e:
		logger.exception(f"Agentic v2 scan job failed: {e}")
		update_scan_status(
			scan_id,
			status="failed",
			message=f"Agentic v2 scan failed: {str(e)}",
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
