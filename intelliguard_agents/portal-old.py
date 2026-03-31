# Backup of previous portal.py (corrupted or legacy version)
# Do not use directly. See portal.py for the working version.

# ...existing code from portal.py was here...
"""
# Minimal, clean FastAPI portal implementation with valid HTML template
import os
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()

PORTAL_HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IntelliGuard 360 - Developer Portal</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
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
    <div class="container py-5">
        <h1 class="text-center">IntelliGuard 360 - Developer Portal</h1>
        <p class="text-center text-muted">Web UI for developers to submit repos for security scanning and view results.</p>
    </div>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
async def portal_home():
    return HTMLResponse(content=PORTAL_HTML)
from pydantic import BaseModel
class ScanRequest(BaseModel):
    repo_url: str
    branch: Optional[str] = "main"
    pr_id: Optional[int] = None
    scan_types: Optional[list[str]] = None
    pat_token: Optional[str] = None
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(request)
                });
                
                const data = await response.json();
                
                if (data.scan_id) {
                    currentScanId = data.scan_id;
                    pollScanStatus();
                } else {
                    throw new Error(data.detail || 'Failed to start scan');
                }
            } catch (error) {
                alert('Error starting scan: ' + error.message);
                document.getElementById('scanBtn').disabled = false;
                document.getElementById('progressContainer').style.display = 'none';
            }
        });
        
        // Poll scan status
        async function pollScanStatus() {
            if (!currentScanId) return;
            
            try {
                const response = await fetch(`/api/scan/${currentScanId}/status`);
                const status = await response.json();
                
                // Update progress
                document.getElementById('progressBar').style.width = status.progress + '%';
                document.getElementById('progressText').textContent = status.progress + '%';
                document.getElementById('progressMessage').textContent = status.message;
                
                if (status.status === 'completed') {
                    // Show results
                    displayResults(status.result);
                    document.getElementById('progressContainer').style.display = 'none';
                    document.getElementById('scanBtn').disabled = false;
                    addToHistory(status);
                } else if (status.status === 'failed') {
                    alert('Scan failed: ' + status.message);
                    document.getElementById('progressContainer').style.display = 'none';
                    document.getElementById('scanBtn').disabled = false;
                } else {
                    // Continue polling
                    setTimeout(pollScanStatus, 2000);
                }
            } catch (error) {
                console.error('Error polling status:', error);
                setTimeout(pollScanStatus, 3000);
            }
        }
        
        // Display results
        function displayResults(result) {
            if (!result) return;
            
            scanResults = result;
            
            document.getElementById('resultsCard').style.display = 'block';
            document.getElementById('welcomeCard').style.display = 'none';
            
            // Update summary stats
            const riskScore = result.risk_score || 0;
            const riskScoreEl = document.getElementById('riskScore');
            riskScoreEl.textContent = riskScore;
            riskScoreEl.className = 'stat-number risk-score ' + getRiskClass(riskScore);
            
            document.getElementById('criticalCount').textContent = result.summary?.by_severity?.critical || 0;
            document.getElementById('highCount').textContent = result.summary?.by_severity?.high || 0;
            document.getElementById('mediumCount').textContent = result.summary?.by_severity?.medium || 0;
            
            // Display findings
            displayFindings(result.findings || []);
            
            // Display compliance
            displayCompliance(result.compliance || {});
            
            // Display test suggestions
            displayTestSuggestions(result.test_suggestions || {});
            
            // Display recommendations
            displayRecommendations(result.recommendations || []);
            
            // Display AI analysis (if available)
            displayAIAnalysis(result.ai_analysis || null);
        }
        
        function getRiskClass(score) {
            if (score >= 70) return 'risk-critical';
            if (score >= 50) return 'risk-high';
            if (score >= 25) return 'risk-medium';
            return 'risk-low';
        }
        
        function displayFindings(findings) {
            const container = document.getElementById('findingsList');
            
            if (!findings.length) {
                container.innerHTML = '<p class="text-success text-center py-4"><i class="bi bi-check-circle me-2"></i>No security findings detected!</p>';
                return;
            }
            
            container.innerHTML = findings.map(f => `
                <div class="finding-card ${f.severity}">
                    <div class="d-flex justify-content-between align-items-start mb-2">
                        <span class="severity-badge severity-${f.severity}">${f.severity.toUpperCase()}</span>
                        <small class="text-muted">${f.tool}</small>
                    </div>
                    <h6>${f.message}</h6>
                    <div class="text-muted small mb-2">
                        <i class="bi bi-file-code me-1"></i>${f.file}:${f.line}
                        ${f.cwe_id ? `<span class="ms-2"><i class="bi bi-shield me-1"></i>${f.cwe_id}</span>` : ''}
                    </div>
                    ${f.code_snippet ? `<div class="code-snippet">${escapeHtml(f.code_snippet)}</div>` : ''}
                    ${f.fix_suggestion ? `<div class="mt-2 text-success small"><i class="bi bi-lightbulb me-1"></i>${f.fix_suggestion}</div>` : ''}
                </div>
            `).join('');
        }
        
        function displayCompliance(compliance) {
            const container = document.getElementById('complianceResults');
            
            if (!compliance.violations?.length) {
                container.innerHTML = `
                    <div class="text-center py-4">
                        <i class="bi bi-check-circle text-success display-4"></i>
                        <h5 class="mt-3">Compliance Score: ${compliance.score || 100}%</h5>
                        <p class="text-muted">No compliance violations detected</p>
                    </div>
                `;
                return;
            }
            
            container.innerHTML = `
                <div class="mb-4">
                    <h5>Compliance Score: <span class="${compliance.compliant ? 'text-success' : 'text-warning'}">${compliance.score || 0}%</span></h5>
                </div>
                ${compliance.violations.map(v => `
                    <div class="finding-card medium">
                        <span class="severity-badge severity-${v.severity}">${v.standard}</span>
                        <h6 class="mt-2">${v.type}</h6>
                        <p class="text-muted small mb-0">${v.message}</p>
                        <small class="text-muted"><i class="bi bi-file-code me-1"></i>${v.file}</small>
                    </div>
                `).join('')}
            `;
        }
        
        function displayTestSuggestions(tests) {
            const container = document.getElementById('testSuggestions');
            
            if (!tests.test_suggestions?.length) {
                container.innerHTML = '<p class="text-muted text-center py-4">No test suggestions available</p>';
                return;
            }
            
            container.innerHTML = `
                <div class="mb-3">
                    <strong>Estimated Tests Needed:</strong> ${tests.estimated_tests_needed}
                </div>
                ${tests.test_suggestions.map(t => `
                    <div class="finding-card">
                        <div class="d-flex justify-content-between">
                            <h6><i class="bi bi-code-slash me-1"></i>${t.name}</h6>
                            <span class="badge bg-${t.priority === 'high' ? 'danger' : 'warning'}">${t.priority}</span>
                        </div>
                        <small class="text-muted">${t.file}</small>
                        <div class="mt-2">
                            <strong>Suggested Tests:</strong>
                            <ul class="mb-0">
                                ${t.test_cases.map(tc => `<li><code>${tc}</code></li>`).join('')}
                            </ul>
                        </div>
                    </div>
                `).join('')}
            `;
        }
        
        function displayRecommendations(recommendations) {
            const container = document.getElementById('recommendations');
            
            if (!recommendations.length) {
                container.innerHTML = '<p class="text-muted text-center py-4">No additional recommendations</p>';
                return;
            }
            
            container.innerHTML = recommendations.map((r, i) => `
                <div class="finding-card">
                    <h6><i class="bi bi-lightbulb text-warning me-2"></i>${r.title || 'Recommendation ' + (i+1)}</h6>
                    <p class="text-muted mb-0">${r.description || r}</p>
                </div>
            `).join('');
        }
        
        function displayAIAnalysis(analysis) {
            const container = document.getElementById('aiAnalysis');
            
            if (!analysis) {
                container.innerHTML = `
                    <div class="text-center py-4">
                        <i class="bi bi-robot text-muted display-4"></i>
                        <p class="text-muted mt-3">AI analysis not available</p>
                        <small class="text-muted">Configure Azure OpenAI in .env to enable GPT-powered insights</small>
                    </div>
                `;
                return;
            }
            
            let html = `
                <div class="mb-4">
                    <div class="d-flex align-items-center mb-3">
                        <i class="bi bi-robot text-info me-2 display-6"></i>
                        <div>
                            <h5 class="mb-0">AI-Powered Analysis</h5>
                            <small class="text-muted">Model: ${analysis.model || 'GPT-4'}</small>
                        </div>
                    </div>
                </div>
            `;
            
            // Risk Assessment
            if (analysis.risk_assessment) {
                html += `
                    <div class="finding-card mb-3">
                        <h6><i class="bi bi-shield-exclamation text-warning me-2"></i>Risk Assessment</h6>
                        <p class="mb-0">${analysis.risk_assessment}</p>
                    </div>
                `;
            }
            
            // Best Practices
            if (analysis.best_practices && analysis.best_practices.length > 0) {
                html += `
                    <div class="finding-card mb-3">
                        <h6><i class="bi bi-check2-circle text-success me-2"></i>Best Practices</h6>
                        <ul class="mb-0">
                            ${analysis.best_practices.map(bp => `<li>${bp}</li>`).join('')}
                        </ul>
                    </div>
                `;
            }
            
            // AI Recommendations
            if (analysis.recommendations && analysis.recommendations.length > 0) {
                html += `
                    <div class="finding-card">
                        <h6><i class="bi bi-stars text-info me-2"></i>AI Recommendations</h6>
                        ${analysis.recommendations.map(r => `
                            <div class="border-start border-info ps-3 mb-2">
                                <strong>${r.title || 'Suggestion'}</strong>
                                <p class="mb-0 small">${r.description || r}</p>
                            </div>
                        `).join('')}
                    </div>
                `;
            }
            
            container.innerHTML = html;
        }
        
        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }
        
        function addToHistory(status) {
            const container = document.getElementById('recentScans');
            const existing = container.querySelector('.text-muted.text-center');
            if (existing) existing.remove();
            
            const item = document.createElement('div');
            item.className = 'history-item';
            item.innerHTML = `
                <div class="d-flex justify-content-between">
                    <strong>${status.result?.repo_name || 'Repository'}</strong>
                    <small class="text-muted">${new Date().toLocaleTimeString()}</small>
                </div>
                <small class="text-muted">${status.result?.summary?.total_findings || 0} findings</small>
            `;
            item.onclick = () => displayResults(status.result);
            
            container.insertBefore(item, container.firstChild);
        }
        
        function downloadReport() {
            if (!scanResults) return;
            
            const blob = new Blob([JSON.stringify(scanResults, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `intelliguard-report-${new Date().toISOString().split('T')[0]}.json`;
            a.click();
            URL.revokeObjectURL(url);
        }
    </script>
</body>
</html>
"""


# =============================================================================
# API ENDPOINTS
# =============================================================================

@app.get("/", response_class=HTMLResponse)
async def portal_home():
    """Serve the developer portal UI."""
    return HTMLResponse(content=PORTAL_HTML)


@app.get("/api/health")
async def api_health():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "IntelliGuard Developer Portal",
        "version": "2.0.0",
        "ado_configured": ADOConfig().is_configured,
    }


@app.post("/api/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new security scan."""
    from datetime import datetime
    import uuid
    
    scan_id = f"scan_{uuid.uuid4().hex[:8]}"
    
    # Create scan status
    _scan_jobs[scan_id] = ScanStatus(
        scan_id=scan_id,
        status="pending",
        progress=0,
        message="Initializing scan...",
        started_at=datetime.now().isoformat(),
    )
    
    # Run scan in background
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
    """Get the status of a scan."""
    status = get_scan_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="Scan not found")
    return status


@app.post("/api/scan/local")
async def scan_local_files(files: dict[str, str], scan_types: list[str] = None):
    """Scan locally provided files (for testing without ADO)."""
    scanner = get_scanner()
    scan_types = scan_types or ["sast", "secrets", "iac"]
    
    result = await scanner.scan_code(files, scan_types)
    
    # Add compliance check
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


# =============================================================================
# BACKGROUND SCAN JOB
# =============================================================================

async def run_scan_job(
    scan_id: str,
    repo_url: str,
    branch: str,
    pr_id: Optional[int],
    scan_types: list[str],
    pat_token: Optional[str],
):
    """Run the full scan job in background."""
    try:
        update_scan_status(scan_id, status="running", progress=5, message="Connecting to Azure DevOps...")
        
        # Parse URL and create ADO service
        org, project, repo_name = parse_ado_url(repo_url)
        logger.info(f"Parsed ADO URL - Org: {org}, Project: {project}, Repo: {repo_name}")
        
        if not org:
            update_scan_status(
                scan_id,
                status="failed",
                message="Invalid Azure DevOps URL. Expected format: https://dev.azure.com/org/project/_git/repo"
            )
            return
        
        # Get PAT token from request or environment
        effective_pat = pat_token or os.getenv("ADO_PAT_TOKEN", "")
        logger.info(f"PAT token provided: {'Yes (from UI)' if pat_token else ('Yes (from env)' if effective_pat else 'No')}")
        
        config = ADOConfig(
            organization=org,
            project=project,
            pat_token=effective_pat,
        )
        
        if not config.is_configured:
            # Demo mode with sample data
            logger.warning("ADO not configured (no PAT token) - running in DEMO MODE")
            update_scan_status(scan_id, progress=10, message="Running in demo mode (no PAT token provided)...")
            await run_demo_scan(scan_id, repo_name, scan_types)
            return
        
        logger.info(f"Connecting to ADO: {config.base_url}/{project}/_git/{repo_name}")
        ado_service = ADOService(config)
        
        try:
            update_scan_status(scan_id, progress=10, message=f"Fetching files from {repo_name}...")
            
            # Fetch files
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
            
            # Log the files being scanned
            logger.info(f"Files to scan: {list(files.keys())[:10]}{'...' if len(files) > 10 else ''}")
            
            update_scan_status(
                scan_id,
                progress=30,
                message=f"Orchestrating agentic workflow for {len(files)} files..."
            )

            # Prefer the agentic workflow so the LLM reasons and calls tools autonomously.
            # Temporarily set ADO PAT so the agent's fetch_repo_files tool can access the repo.
            from intelliguard_agents import security_workflow

            old_pat = os.environ.get("ADO_PAT_TOKEN")
            if effective_pat:
                os.environ["ADO_PAT_TOKEN"] = effective_pat

            try:
                # Build a concise prompt the agent can use to orchestrate the scan and return structured JSON
                prompt = (
                    f"Perform a full security assessment for repository {repo_name} "
                    f"(repo_url={repo_url}, branch={branch}, pr_id={pr_id}) and return a JSON object with keys: "
                    "repo_name, scan_id, files_scanned, findings (list), summary, risk_score, risk_level, compliance, test_suggestions, recommendations"
                )

                # Always use the agent wrapper, not the raw workflow
                agent = security_workflow.create_intelliguard_workflow_agent()
                agent_output = await agent.run(prompt)

                # Agent may return a JSON string or an object-like response; try to parse
                try:
                    if hasattr(agent_output, 'text'):
                        agent_text = agent_output.text
                    else:
                        agent_text = str(agent_output)
                    parsed = json.loads(agent_text)
                except Exception:
                    # Keep agent output as text summary if not JSON
                    parsed = {"agent_text": str(agent_output)}

                # Map back into expected result shape used by portal
                scan_result = parsed

                # Fallbacks for compliance/test suggestions if agent did not include them
                compliance_result = parsed.get("compliance", {}) if isinstance(parsed, dict) else {}
                test_suggestions = parsed.get("test_suggestions", {}) if isinstance(parsed, dict) else {}

                # Build recommendations (augment agent recommendations if needed)
                recommendations = parsed.get("recommendations", []) if isinstance(parsed, dict) else []
                risk_score = parsed.get("risk_score", 0) if isinstance(parsed, dict) else 0
            finally:
                # restore previous env var
                if old_pat is None:
                    os.environ.pop("ADO_PAT_TOKEN", None)
                else:
                    os.environ["ADO_PAT_TOKEN"] = old_pat
            
            # =========================================================
            # AI-POWERED ANALYSIS using GPT model
            # =========================================================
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
                    # Merge AI recommendations with pattern-based ones
                    if ai_analysis.get("recommendations"):
                        recommendations.extend(ai_analysis["recommendations"])
            except Exception as e:
                logger.warning(f"AI analysis skipped (non-critical): {e}")
            
            # Final result - support both legacy ScanResult objects and agent-produced dicts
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

            # Agent may include AI analysis content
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
    """Run a demo scan with sample data."""
    import random
    
    # Simulate scanning progress
    for progress, message in [
        (20, "Analyzing code structure..."),
        (40, "Running SAST scan..."),
        (60, "Checking for secrets..."),
        (80, "Evaluating compliance..."),
    ]:
        update_scan_status(scan_id, progress=progress, message=message)
        await asyncio.sleep(1)
    
    # Generate demo findings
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


def calculate_risk_score(scan_result: ScanResult, compliance: dict) -> int:
    """Calculate overall risk score."""
    score = 0
    
    # Severity-based scoring
    score += scan_result.critical_count * 25
    score += scan_result.high_count * 15
    score += scan_result.medium_count * 5
    score += scan_result.low_count * 1
    
    # Compliance impact
    if compliance and not compliance.get("compliant", True):
        score += 20
    
    return min(100, score)


def get_risk_level(score: int) -> str:
    """Get risk level from score."""
    if score >= 70:
        return "critical"
    elif score >= 50:
        return "high"
    elif score >= 25:
        return "medium"
    return "low"


def generate_recommendations(scan_result: ScanResult, compliance: dict) -> list[dict]:
    """Generate recommendations based on findings."""
    recommendations = []
    
    categories_found = set(f.category for f in scan_result.findings)
    
    if "secrets" in categories_found:
        recommendations.append({
            "title": "Implement Secret Management",
            "description": "Use Azure Key Vault, AWS Secrets Manager, or similar service to manage secrets. Never commit secrets to source control.",
        })
    
    if "sast" in categories_found:
        recommendations.append({
            "title": "Address Code Vulnerabilities",
            "description": "Review and fix identified code vulnerabilities. Consider adding security-focused code reviews to your development process.",
        })
    
    if "iac" in categories_found:
        recommendations.append({
            "title": "Harden Infrastructure Configuration",
            "description": "Review IaC templates for security misconfigurations. Enable encryption, restrict network access, and follow least privilege principles.",
        })
    
    if compliance and not compliance.get("compliant", True):
        recommendations.append({
            "title": "Address Compliance Violations",
            "description": "Review and remediate compliance violations for GDPR, SOC2, and other applicable standards.",
        })
    
    return recommendations


# =============================================================================
# MAIN
# =============================================================================

def main():
    """Run the developer portal."""
    import uvicorn
    
    port = int(os.getenv("PORTAL_PORT", "8080"))
    host = os.getenv("PORTAL_HOST", "127.0.0.1")
    
    print("=" * 60)
    print("IntelliGuard 360 - Developer Portal")
    print("=" * 60)
    print(f"Portal URL: http://{host}:{port}")
    print(f"API Docs: http://{host}:{port}/docs")
    print("=" * 60)
    
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
