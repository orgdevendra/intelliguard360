"""
IntelliGuard 360 - Enhanced Workflow Orchestrator
End-to-end automated security workflow with real ADO integration.
"""

import os
import json
import asyncio
import logging
from datetime import datetime
from typing import Optional, Any
from dataclasses import dataclass, field, asdict
from enum import Enum

from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


class WorkflowStage(str, Enum):
    """Workflow stages."""
    INIT = "init"
    FETCH_CODE = "fetch_code"
    SAST_SCAN = "sast_scan"
    SECRETS_SCAN = "secrets_scan"
    IAC_SCAN = "iac_scan"
    DEPENDENCY_SCAN = "dependency_scan"
    COMPLIANCE_CHECK = "compliance_check"
    TEST_ANALYSIS = "test_analysis"
    RISK_SCORING = "risk_scoring"
    APPROVAL_CHECK = "approval_check"
    REMEDIATION = "remediation"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class WorkflowState:
    """State of the workflow execution."""
    workflow_id: str
    repo_url: str
    branch: str
    pr_id: Optional[int] = None
    current_stage: WorkflowStage = WorkflowStage.INIT
    progress: int = 0
    
    # Results from each stage
    files: dict = field(default_factory=dict)
    sast_findings: list = field(default_factory=list)
    secrets_findings: list = field(default_factory=list)
    iac_findings: list = field(default_factory=list)
    dependency_findings: list = field(default_factory=list)
    compliance_result: dict = field(default_factory=dict)
    test_suggestions: dict = field(default_factory=dict)
    risk_score: int = 0
    risk_level: str = "low"
    approval_status: str = "pending"
    approval_required_by: list = field(default_factory=list)
    remediation_suggestions: list = field(default_factory=list)
    
    # Metadata
    started_at: str = ""
    completed_at: str = ""
    duration_seconds: float = 0.0
    error_message: str = ""
    
    # Callbacks for real-time updates
    _on_stage_change: Any = None
    _on_progress_update: Any = None
    
    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "workflow_id": self.workflow_id,
            "repo_url": self.repo_url,
            "branch": self.branch,
            "pr_id": self.pr_id,
            "current_stage": self.current_stage.value,
            "progress": self.progress,
            "files_count": len(self.files),
            "findings": {
                "sast": len(self.sast_findings),
                "secrets": len(self.secrets_findings),
                "iac": len(self.iac_findings),
                "dependencies": len(self.dependency_findings),
                "total": len(self.sast_findings) + len(self.secrets_findings) + 
                         len(self.iac_findings) + len(self.dependency_findings),
            },
            "all_findings": self.sast_findings + self.secrets_findings + 
                           self.iac_findings + self.dependency_findings,
            "compliance": self.compliance_result,
            "test_suggestions": self.test_suggestions,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "approval_status": self.approval_status,
            "approval_required_by": self.approval_required_by,
            "remediation_suggestions": self.remediation_suggestions,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "error_message": self.error_message,
        }


class EnhancedIntelliGuardWorkflow:
    """
    End-to-end security workflow orchestrator.
    Coordinates all agents for comprehensive security analysis.
    """
    
    def __init__(self):
        # Lazy imports to avoid circular dependencies
        self._ado_service = None
        self._scanner = None
        self._compliance_checker = None
        self._test_generator = None
    
    async def _get_ado_service(self, config=None):
        """Get or create ADO service."""
        if self._ado_service is None:
            from intelliguard_agents.services.ado_service import ADOService, ADOConfig
            self._ado_service = ADOService(config or ADOConfig())
        return self._ado_service
    
    async def _get_scanner(self):
        """Get code scanner."""
        if self._scanner is None:
            from intelliguard_agents.services.code_scanner import get_scanner
            self._scanner = get_scanner()
        return self._scanner
    
    async def _get_compliance_checker(self):
        """Get compliance checker."""
        if self._compliance_checker is None:
            from intelliguard_agents.services.code_scanner import get_compliance_checker
            self._compliance_checker = get_compliance_checker()
        return self._compliance_checker
    
    async def _get_test_generator(self):
        """Get test generator."""
        if self._test_generator is None:
            from intelliguard_agents.services.code_scanner import get_test_generator
            self._test_generator = get_test_generator()
        return self._test_generator
    
    async def run_workflow(
        self,
        repo_url: str,
        branch: str = "main",
        pr_id: Optional[int] = None,
        pat_token: Optional[str] = None,
        on_stage_change: callable = None,
        on_progress_update: callable = None,
    ) -> WorkflowState:
        """
        Run the complete security workflow.
        """
        import uuid
        
        # Initialize workflow state
        state = WorkflowState(
            workflow_id=f"wf_{uuid.uuid4().hex[:8]}",
            repo_url=repo_url,
            branch=branch,
            pr_id=pr_id,
            started_at=datetime.now().isoformat(),
            _on_stage_change=on_stage_change,
            _on_progress_update=on_progress_update,
        )
        
        try:
            # Stage 1: Fetch code from ADO
            await self._run_stage(state, WorkflowStage.FETCH_CODE, 
                                  self._stage_fetch_code, pat_token)
            
            if not state.files:
                raise ValueError("No files retrieved from repository")
            
            # Stage 2: SAST Scan
            await self._run_stage(state, WorkflowStage.SAST_SCAN,
                                  self._stage_sast_scan)
            
            # Stage 3: Secrets Scan
            await self._run_stage(state, WorkflowStage.SECRETS_SCAN,
                                  self._stage_secrets_scan)
            
            # Stage 4: IaC Scan
            await self._run_stage(state, WorkflowStage.IAC_SCAN,
                                  self._stage_iac_scan)
            
            # Stage 5: Dependency Scan
            await self._run_stage(state, WorkflowStage.DEPENDENCY_SCAN,
                                  self._stage_dependency_scan)
            
            # Stage 6: Compliance Check
            await self._run_stage(state, WorkflowStage.COMPLIANCE_CHECK,
                                  self._stage_compliance_check)
            
            # Stage 7: Test Analysis
            await self._run_stage(state, WorkflowStage.TEST_ANALYSIS,
                                  self._stage_test_analysis)
            
            # Stage 8: Risk Scoring
            await self._run_stage(state, WorkflowStage.RISK_SCORING,
                                  self._stage_risk_scoring)
            
            # Stage 9: Approval Check
            await self._run_stage(state, WorkflowStage.APPROVAL_CHECK,
                                  self._stage_approval_check)
            
            # Stage 10: Remediation Suggestions
            await self._run_stage(state, WorkflowStage.REMEDIATION,
                                  self._stage_remediation)
            
            # Complete
            state.current_stage = WorkflowStage.COMPLETE
            state.progress = 100
            state.completed_at = datetime.now().isoformat()
            state.duration_seconds = (
                datetime.fromisoformat(state.completed_at) - 
                datetime.fromisoformat(state.started_at)
            ).total_seconds()
            
            self._notify_stage_change(state)
            
        except Exception as e:
            state.current_stage = WorkflowStage.FAILED
            state.error_message = str(e)
            state.completed_at = datetime.now().isoformat()
            logger.exception(f"Workflow failed: {e}")
            self._notify_stage_change(state)
        
        return state
    
    async def _run_stage(self, state: WorkflowState, stage: WorkflowStage, 
                         handler: callable, *args):
        """Run a workflow stage with error handling."""
        state.current_stage = stage
        self._notify_stage_change(state)
        
        logger.info(f"[{state.workflow_id}] Running stage: {stage.value}")
        
        try:
            await handler(state, *args)
        except Exception as e:
            logger.error(f"Stage {stage.value} failed: {e}")
            raise
    
    def _notify_stage_change(self, state: WorkflowState):
        """Notify stage change callback."""
        if state._on_stage_change:
            try:
                state._on_stage_change(state.current_stage.value, state.to_dict())
            except Exception as e:
                logger.warning(f"Stage change callback error: {e}")
    
    def _notify_progress(self, state: WorkflowState, progress: int, message: str = ""):
        """Notify progress update callback."""
        state.progress = progress
        if state._on_progress_update:
            try:
                state._on_progress_update(progress, message)
            except Exception as e:
                logger.warning(f"Progress callback error: {e}")
    
    # =========================================================================
    # WORKFLOW STAGES
    # =========================================================================
    
    async def _stage_fetch_code(self, state: WorkflowState, pat_token: str = None):
        """Stage: Fetch code from Azure DevOps."""
        from intelliguard_agents.services.ado_service import (
            ADOService, ADOConfig, parse_ado_url
        )
        
        self._notify_progress(state, 5, "Connecting to Azure DevOps...")
        
        org, project, repo_name = parse_ado_url(state.repo_url)
        
        if not org:
            # Demo mode
            logger.info("Running in demo mode - generating sample files")
            state.files = self._generate_demo_files()
            self._notify_progress(state, 10, f"Demo mode: {len(state.files)} sample files")
            return
        
        config = ADOConfig(
            organization=org,
            project=project,
            pat_token=pat_token or os.getenv("ADO_PAT_TOKEN", ""),
        )
        
        if not config.is_configured:
            logger.info("ADO not configured - using demo files")
            state.files = self._generate_demo_files()
            self._notify_progress(state, 10, f"Demo mode: {len(state.files)} sample files")
            return
        
        ado_service = await self._get_ado_service(config)
        # Ensure repo_name is set on config for fetch_all_files compatibility
        if hasattr(ado_service, 'config'):
            setattr(ado_service.config, 'repo_name', repo_name)

        try:
            if state.pr_id:
                self._notify_progress(state, 7, f"Fetching PR #{state.pr_id} files...")
                pr_info, file_contents = await ado_service.fetch_pr_files_for_scan(
                    repo_name, state.pr_id, project
                )
                state.files = {path: fc.content for path, fc in file_contents.items()}
            else:
                self._notify_progress(state, 7, f"Fetching branch '{state.branch}' files...")
                file_contents = await ado_service.fetch_files_for_scan(
                    repo_name, branch=state.branch, project=project
                )
                state.files = {path: fc.content for path, fc in file_contents.items()}

            self._notify_progress(state, 10, f"Fetched {len(state.files)} files")

        finally:
            await ado_service.close()
    
    async def _stage_sast_scan(self, state: WorkflowState):
        """Stage: Run SAST scanning."""
        self._notify_progress(state, 15, "Running SAST analysis...")
        if not state.files:
            self._notify_progress(state, 25, "No files to scan for SAST.")
            state.sast_findings = []
            return
        scanner = await self._get_scanner()
        result = await scanner.scan_code(state.files, ["sast"])
        # Defensive: result may be dict if scan failed
        if hasattr(result, "findings") and isinstance(result.findings, list):
            state.sast_findings = [asdict(f) for f in result.findings]
            self._notify_progress(state, 25, f"SAST: {len(state.sast_findings)} findings")
        else:
            self._notify_progress(state, 25, f"SAST scan failed: {getattr(result, 'error', str(result))}")
            state.sast_findings = []
    
    async def _stage_secrets_scan(self, state: WorkflowState):
        """Stage: Run secrets detection."""
        self._notify_progress(state, 30, "Scanning for secrets...")
        if not state.files:
            self._notify_progress(state, 40, "No files to scan for secrets.")
            state.secrets_findings = []
            return
        scanner = await self._get_scanner()
        result = await scanner.scan_code(state.files, ["secrets"])
        if hasattr(result, "findings") and isinstance(result.findings, list):
            state.secrets_findings = [asdict(f) for f in result.findings]
            self._notify_progress(state, 40, f"Secrets: {len(state.secrets_findings)} findings")
        else:
            self._notify_progress(state, 40, f"Secrets scan failed: {getattr(result, 'error', str(result))}")
            state.secrets_findings = []
    
    async def _stage_iac_scan(self, state: WorkflowState):
        """Stage: Run IaC security scan."""
        self._notify_progress(state, 45, "Scanning infrastructure code...")
        iac_files = {k: v for k, v in state.files.items() 
                     if k.endswith(('.tf', '.tfvars', '.bicep', '.arm.json', '.yaml', '.yml'))}
        if not iac_files:
            self._notify_progress(state, 50, "No IaC files found")
            state.iac_findings = []
            return
        scanner = await self._get_scanner()
        result = await scanner.scan_code(iac_files, ["iac"])
        if hasattr(result, "findings") and isinstance(result.findings, list):
            state.iac_findings = [asdict(f) for f in result.findings]
            self._notify_progress(state, 55, f"IaC: {len(state.iac_findings)} findings")
        else:
            self._notify_progress(state, 55, f"IaC scan failed: {getattr(result, 'error', str(result))}")
            state.iac_findings = []
    
    async def _stage_dependency_scan(self, state: WorkflowState):
        """Stage: Scan dependencies for vulnerabilities."""
        self._notify_progress(state, 60, "Scanning dependencies...")
        dep_files = {k: v for k, v in state.files.items() 
                     if k.endswith(('requirements.txt', 'package.json', 'Pipfile', 'setup.py'))}
        if not dep_files:
            self._notify_progress(state, 65, "No dependency files found")
            state.dependency_findings = []
            return
        scanner = await self._get_scanner()
        result = await scanner.scan_code(dep_files, ["dependencies"])
        if hasattr(result, "findings") and isinstance(result.findings, list):
            state.dependency_findings = [asdict(f) for f in result.findings]
            self._notify_progress(state, 65, f"Dependencies: {len(state.dependency_findings)} findings")
        else:
            self._notify_progress(state, 65, f"Dependency scan failed: {getattr(result, 'error', str(result))}")
            state.dependency_findings = []
    
    async def _stage_compliance_check(self, state: WorkflowState):
        """Stage: Check compliance with standards."""
        self._notify_progress(state, 70, "Checking compliance...")
        
        checker = await self._get_compliance_checker()
        state.compliance_result = await checker.check_compliance(state.files)
        
        score = state.compliance_result.get("score", 100)
        self._notify_progress(state, 75, f"Compliance score: {score}%")
    
    async def _stage_test_analysis(self, state: WorkflowState):
        """Stage: Analyze code for test coverage suggestions."""
        self._notify_progress(state, 78, "Analyzing test coverage...")
        
        generator = await self._get_test_generator()
        state.test_suggestions = await generator.analyze_and_suggest_tests(state.files)
        
        count = state.test_suggestions.get("estimated_tests_needed", 0)
        self._notify_progress(state, 82, f"Test suggestions: {count} recommended")
    
    async def _stage_risk_scoring(self, state: WorkflowState):
        """Stage: Calculate overall risk score."""
        self._notify_progress(state, 85, "Calculating risk score...")
        
        all_findings = (
            state.sast_findings + 
            state.secrets_findings + 
            state.iac_findings + 
            state.dependency_findings
        )
        
        critical = len([f for f in all_findings if f.get("severity") == "critical"])
        high = len([f for f in all_findings if f.get("severity") == "high"])
        medium = len([f for f in all_findings if f.get("severity") == "medium"])
        low = len([f for f in all_findings if f.get("severity") == "low"])
        
        score = (critical * 25) + (high * 15) + (medium * 5) + (low * 1)
        
        if not state.compliance_result.get("compliant", True):
            score += 15
        
        state.risk_score = min(100, score)
        state.risk_level = self._get_risk_level(state.risk_score)
        
        self._notify_progress(state, 88, f"Risk score: {state.risk_score} ({state.risk_level})")
    
    async def _stage_approval_check(self, state: WorkflowState):
        """Stage: Determine approval requirements."""
        self._notify_progress(state, 90, "Checking approval requirements...")
        
        approvers_map = {
            "critical": ["security-team", "architecture-team", "tech-lead", "manager"],
            "high": ["security-team", "tech-lead"],
            "medium": ["qa-team", "peer-reviewer"],
            "low": [],
        }
        
        state.approval_required_by = approvers_map.get(state.risk_level, [])
        
        if state.risk_level == "low":
            state.approval_status = "auto-approved"
        else:
            state.approval_status = "pending"
        
        self._notify_progress(state, 92, f"Approval: {state.approval_status}")
    
    async def _stage_remediation(self, state: WorkflowState):
        """Stage: Generate remediation suggestions."""
        self._notify_progress(state, 95, "Generating remediation suggestions...")
        
        suggestions = []
        
        categories = set()
        for f in (state.sast_findings + state.secrets_findings + 
                  state.iac_findings + state.dependency_findings):
            categories.add(f.get("category", "unknown"))
        
        if "secrets" in categories:
            suggestions.append({
                "priority": "critical",
                "category": "secrets",
                "title": "Remove Hardcoded Secrets",
                "description": "Move all secrets to Azure Key Vault or environment variables.",
            })
        
        if "sast" in categories:
            suggestions.append({
                "priority": "high",
                "category": "sast",
                "title": "Fix Code Vulnerabilities",
                "description": "Address identified vulnerabilities including SQL injection, XSS.",
            })
        
        if "iac" in categories:
            suggestions.append({
                "priority": "high",
                "category": "iac",
                "title": "Harden Infrastructure",
                "description": "Enable encryption, restrict network access, implement least privilege.",
            })
        
        if "dependency" in categories:
            suggestions.append({
                "priority": "high",
                "category": "dependencies",
                "title": "Update Vulnerable Dependencies",
                "description": "Upgrade packages with known CVEs to patched versions.",
            })
        
        state.remediation_suggestions = suggestions
        self._notify_progress(state, 98, f"{len(suggestions)} remediation items")
    
    def _get_risk_level(self, score: int) -> str:
        """Get risk level from score."""
        if score >= 70:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 25:
            return "medium"
        return "low"
    
    def _generate_demo_files(self) -> dict:
        """Generate demo files for testing without ADO."""
        return {
            "/src/app.py": '''
import os
from flask import Flask, request

app = Flask(__name__)
API_KEY = "sk-demo-secret-key-12345"  # Hardcoded secret

@app.route('/user/<user_id>')
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return execute_query(query)
''',
            "/src/config.py": '''
DATABASE_URL = "postgresql://user:password123@localhost/db"
SECRET_KEY = "my-super-secret-key-dont-share"
''',
            "/terraform/main.tf": '''
resource "aws_s3_bucket" "data" {
  bucket = "my-data-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
''',
            "/requirements.txt": '''
flask==2.0.0
requests==2.28.0
django==4.1.0
''',
        }


# Singleton
_enhanced_workflow: Optional[EnhancedIntelliGuardWorkflow] = None

def get_enhanced_workflow() -> EnhancedIntelliGuardWorkflow:
    global _enhanced_workflow
    if _enhanced_workflow is None:
        _enhanced_workflow = EnhancedIntelliGuardWorkflow()
    return _enhanced_workflow


async def test_workflow():
    """Test the workflow."""
    print("=" * 60)
    print("IntelliGuard 360 - Enhanced Workflow Test")
    print("=" * 60)
    
    workflow = get_enhanced_workflow()
    
    state = await workflow.run_workflow(
        repo_url="https://dev.azure.com/demo/project/_git/repo",
        branch="main",
        on_stage_change=lambda stage, data: print(f"  Stage: {stage}"),
        on_progress_update=lambda progress, msg: print(f"  [{progress}%] {msg}"),
    )
    
    print("\n" + "=" * 60)
    print("WORKFLOW RESULTS")
    print("=" * 60)
    print(json.dumps(state.to_dict(), indent=2))
    
    return state


if __name__ == "__main__":
    asyncio.run(test_workflow())
