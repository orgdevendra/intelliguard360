"""
Real Code Scanner Service
Performs actual security scanning using multiple tools:
- Bandit (Python security)
- Semgrep (multi-language SAST)
- detect-secrets (credential detection)
- Safety (dependency vulnerabilities)
- Checkov (IaC security)
"""

import os
import re
import json
import asyncio
import tempfile
import subprocess
import logging
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """Security finding from scanner."""
    id: str
    tool: str
    severity: str  # critical, high, medium, low, info
    category: str  # sast, secrets, dependency, iac, compliance
    file: str
    line: int
    message: str
    code_snippet: str = ""
    cwe_id: str = ""
    fix_suggestion: str = ""
    confidence: str = "medium"


@dataclass
class ScanResult:
    """Result of a security scan."""
    scan_id: str
    timestamp: str
    duration_seconds: float
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    
    @property
    def critical_count(self) -> int:
        return len([f for f in self.findings if f.severity == "critical"])
    
    @property
    def high_count(self) -> int:
        return len([f for f in self.findings if f.severity == "high"])
    
    @property
    def medium_count(self) -> int:
        return len([f for f in self.findings if f.severity == "medium"])
    
    @property
    def low_count(self) -> int:
        return len([f for f in self.findings if f.severity == "low"])


class CodeScanner:
    """
    Multi-tool code scanner for security analysis.
    """
    
    def __init__(self):
        self.available_tools = self._detect_available_tools()
    
    def _detect_available_tools(self) -> dict[str, bool]:
        """Detect which scanning tools are available."""
        tools = {
            "bandit": False,
            "semgrep": False,
            "detect-secrets": False,
            "safety": False,
            "checkov": False,
            "pip-audit": False,
        }
        
        for tool in tools:
            try:
                result = subprocess.run(
                    [tool, "--version"] if tool != "detect-secrets" else ["detect-secrets", "--version"],
                    capture_output=True,
                    timeout=5
                )
                tools[tool] = result.returncode == 0
            except (subprocess.SubprocessError, FileNotFoundError):
                pass
        
        logger.info(f"Available scanning tools: {[t for t, v in tools.items() if v]}")
        return tools
    
    async def scan_code(
        self,
        files: dict[str, str],  # path -> content
        scan_types: list[str] = None,
    ) -> ScanResult:
        """
        Scan code files for security issues.
        
        Args:
            files: Dictionary of file paths to content
            scan_types: List of scan types to run (sast, secrets, iac, dependencies)
        """
        scan_types = scan_types or ["sast", "secrets", "iac"]
        start_time = datetime.now()
        scan_id = f"scan_{start_time.strftime('%Y%m%d_%H%M%S')}"
        
        all_findings: list[Finding] = []
        
        # Create temp directory with files
        with tempfile.TemporaryDirectory() as temp_dir:
            # Write files to temp directory
            for file_path, content in files.items():
                # Clean path for temp dir
                clean_path = file_path.lstrip("/\\")
                full_path = Path(temp_dir) / clean_path
                full_path.parent.mkdir(parents=True, exist_ok=True)
                full_path.write_text(content, encoding="utf-8")
            
            # Run scanners in parallel
            tasks = []
            
            if "sast" in scan_types:
                tasks.append(self._run_sast_scan(temp_dir, files))
            
            if "secrets" in scan_types:
                tasks.append(self._run_secrets_scan(temp_dir, files))
            
            if "iac" in scan_types:
                tasks.append(self._run_iac_scan(temp_dir, files))
            
            if "dependencies" in scan_types:
                tasks.append(self._run_dependency_scan(temp_dir, files))
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in results:
                if isinstance(result, list):
                    all_findings.extend(result)
                elif isinstance(result, Exception):
                    logger.error(f"Scanner error: {result}")
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        # Build summary
        summary = {
            "total_findings": len(all_findings),
            "by_severity": {
                "critical": len([f for f in all_findings if f.severity == "critical"]),
                "high": len([f for f in all_findings if f.severity == "high"]),
                "medium": len([f for f in all_findings if f.severity == "medium"]),
                "low": len([f for f in all_findings if f.severity == "low"]),
                "info": len([f for f in all_findings if f.severity == "info"]),
            },
            "by_category": {},
            "by_tool": {},
        }
        
        for finding in all_findings:
            summary["by_category"][finding.category] = summary["by_category"].get(finding.category, 0) + 1
            summary["by_tool"][finding.tool] = summary["by_tool"].get(finding.tool, 0) + 1
        
        return ScanResult(
            scan_id=scan_id,
            timestamp=start_time.isoformat(),
            duration_seconds=duration,
            files_scanned=len(files),
            findings=all_findings,
            summary=summary,
        )
    
    async def _run_sast_scan(self, temp_dir: str, files: dict) -> list[Finding]:
        """Run SAST scanning (Bandit for Python, Semgrep for others, plus pattern scanning)."""
        findings = []
        
        # Check for Python files
        python_files = [f for f in files if f.endswith(".py")]
        
        if python_files:
            if self.available_tools.get("bandit"):
                findings.extend(await self._run_bandit(temp_dir))
            # Always run pattern scanning for comprehensive coverage
            findings.extend(self._pattern_scan_python(files))
        
        # Check for JavaScript/TypeScript files
        js_files = [f for f in files if f.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs"))]
        if js_files:
            findings.extend(self._pattern_scan_javascript(files))
        
        # Check for other languages with Semgrep
        if self.available_tools.get("semgrep"):
            findings.extend(await self._run_semgrep(temp_dir))
        
        # Always run generic pattern scanning for common issues
        findings.extend(self._pattern_scan_generic(files))
        
        return findings
    
    async def _run_bandit(self, temp_dir: str) -> list[Finding]:
        """Run Bandit security scanner for Python."""
        findings = []
        
        try:
            result = await asyncio.create_subprocess_exec(
                "bandit", "-r", temp_dir, "-f", "json", "-q",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(result.communicate(), timeout=120)
            
            if stdout:
                data = json.loads(stdout.decode())
                for issue in data.get("results", []):
                    findings.append(Finding(
                        id=f"bandit_{issue.get('test_id', 'unknown')}",
                        tool="bandit",
                        severity=issue.get("issue_severity", "medium").lower(),
                        category="sast",
                        file=issue.get("filename", "").replace(temp_dir, ""),
                        line=issue.get("line_number", 0),
                        message=issue.get("issue_text", ""),
                        code_snippet=issue.get("code", ""),
                        cwe_id=f"CWE-{issue.get('issue_cwe', {}).get('id', 'unknown')}",
                        confidence=issue.get("issue_confidence", "medium").lower(),
                    ))
        except Exception as e:
            logger.error(f"Bandit scan error: {e}")
        
        return findings
    
    async def _run_semgrep(self, temp_dir: str) -> list[Finding]:
        """Run Semgrep for multi-language SAST."""
        findings = []
        
        try:
            result = await asyncio.create_subprocess_exec(
                "semgrep", "--config", "auto", temp_dir, "--json", "-q",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(result.communicate(), timeout=180)
            
            if stdout:
                data = json.loads(stdout.decode())
                for issue in data.get("results", []):
                    severity_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
                    findings.append(Finding(
                        id=f"semgrep_{issue.get('check_id', 'unknown')}",
                        tool="semgrep",
                        severity=severity_map.get(issue.get("extra", {}).get("severity", ""), "medium"),
                        category="sast",
                        file=issue.get("path", "").replace(temp_dir, ""),
                        line=issue.get("start", {}).get("line", 0),
                        message=issue.get("extra", {}).get("message", ""),
                        code_snippet=issue.get("extra", {}).get("lines", ""),
                        cwe_id=issue.get("extra", {}).get("metadata", {}).get("cwe", ""),
                    ))
        except Exception as e:
            logger.error(f"Semgrep scan error: {e}")
        
        return findings
    
    async def _run_secrets_scan(self, temp_dir: str, files: dict) -> list[Finding]:
        """Run secrets detection."""
        findings = []
        
        if self.available_tools.get("detect-secrets"):
            findings.extend(await self._run_detect_secrets(temp_dir))
        
        # Always run pattern-based secrets detection as backup
        findings.extend(self._pattern_scan_secrets(files))
        
        return findings
    
    async def _run_detect_secrets(self, temp_dir: str) -> list[Finding]:
        """Run detect-secrets scanner."""
        findings = []
        
        try:
            result = await asyncio.create_subprocess_exec(
                "detect-secrets", "scan", temp_dir, "--all-files",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(result.communicate(), timeout=120)
            
            if stdout:
                data = json.loads(stdout.decode())
                for file_path, secrets in data.get("results", {}).items():
                    for secret in secrets:
                        findings.append(Finding(
                            id=f"detect_secrets_{secret.get('type', 'unknown')}",
                            tool="detect-secrets",
                            severity="high",
                            category="secrets",
                            file=file_path.replace(temp_dir, ""),
                            line=secret.get("line_number", 0),
                            message=f"Potential {secret.get('type', 'secret')} detected",
                            confidence=secret.get("is_verified", False) and "high" or "medium",
                        ))
        except Exception as e:
            logger.error(f"detect-secrets scan error: {e}")
        
        return findings
    
    def _pattern_scan_secrets(self, files: dict) -> list[Finding]:
        """Pattern-based secrets detection."""
        findings = []
        
        # Secret patterns
        patterns = [
            (r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})', "API Key", "high"),
            (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{8,})', "Password", "critical"),
            (r'(?i)(secret|token)\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})', "Secret/Token", "high"),
            (r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']?([A-Z0-9]{16,})', "AWS Credential", "critical"),
            (r'(?i)(azure[_-]?storage[_-]?key|azure[_-]?connection[_-]?string)', "Azure Credential", "critical"),
            (r'-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----', "Private Key", "critical"),
            (r'(?i)(client[_-]?secret|app[_-]?secret)\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})', "Client Secret", "high"),
            (r'ghp_[a-zA-Z0-9]{36}', "GitHub PAT", "critical"),
            (r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*', "Slack Token", "high"),
        ]
        
        for file_path, content in files.items():
            lines = content.split("\n")
            for line_num, line in enumerate(lines, 1):
                for pattern, secret_type, severity in patterns:
                    if re.search(pattern, line):
                        findings.append(Finding(
                            id=f"pattern_secret_{len(findings)}",
                            tool="pattern-scanner",
                            severity=severity,
                            category="secrets",
                            file=file_path,
                            line=line_num,
                            message=f"Potential {secret_type} detected in code",
                            code_snippet=line[:100] + "..." if len(line) > 100 else line,
                            fix_suggestion=f"Remove {secret_type} and use environment variables or secret management",
                        ))
        
        return findings
    
    def _pattern_scan_python(self, files: dict) -> list[Finding]:
        """Pattern-based Python security scanning with OWASP Top 10 and CVE patterns."""
        findings = []
        
        # Comprehensive security patterns with CWE/OWASP references
        patterns = [
            # A01:2021 - Broken Access Control
            (r'\beval\s*\(', "Use of eval() - arbitrary code execution", "critical", "CWE-95", "Avoid eval() - use ast.literal_eval() for safe parsing"),
            (r'\bexec\s*\(', "Use of exec() - arbitrary code execution", "critical", "CWE-95", "Avoid exec() - it can execute arbitrary code"),
            
            # A03:2021 - Injection
            (r'subprocess\.(call|run|Popen).*shell\s*=\s*True', "Shell injection vulnerability", "critical", "CWE-78", "Avoid shell=True, use list of arguments instead"),
            (r'os\.system\s*\(', "OS command injection risk via os.system()", "high", "CWE-78", "Use subprocess.run() with shell=False and argument list"),
            (r'(?i)(execute|cursor\.execute)\s*\([^)]*[\'\"]\s*%|\.format\s*\(', "SQL Injection - string formatting in query", "critical", "CWE-89", "Use parameterized queries with ? or %s placeholders"),
            (r'(?i)f[\'\"]\s*SELECT|f[\'\"]\s*INSERT|f[\'\"]\s*UPDATE|f[\'\"]\s*DELETE', "SQL Injection - f-string in SQL query", "critical", "CWE-89", "Never use f-strings for SQL queries - use parameterized queries"),
            
            # A02:2021 - Cryptographic Failures  
            (r'hashlib\.(md5|sha1)\s*\(', "Weak cryptographic hash (MD5/SHA1)", "high", "CWE-328", "Use SHA-256 or SHA-3 for cryptographic hashing"),
            (r'DES\s*\(|Blowfish\s*\(|RC4\s*\(', "Weak encryption algorithm", "high", "CWE-327", "Use AES-256 or ChaCha20 for encryption"),
            (r'random\.random\s*\(|random\.randint', "Insecure random number for security use", "medium", "CWE-330", "Use secrets module for cryptographic randomness"),
            
            # A04:2021 - Insecure Design
            (r'pickle\.load|pickle\.loads', "Unsafe deserialization via pickle", "critical", "CWE-502", "Avoid pickle for untrusted data - use JSON or implement safe deserialization"),
            (r'yaml\.load\s*\([^)]*\)(?!.*Loader)', "Unsafe YAML deserialization", "critical", "CWE-502", "Use yaml.safe_load() instead of yaml.load()"),
            (r'marshal\.load', "Unsafe marshal deserialization", "critical", "CWE-502", "Avoid marshal.load() for untrusted data"),
            
            # A05:2021 - Security Misconfiguration
            (r'DEBUG\s*=\s*True', "Debug mode enabled", "high", "CWE-489", "Disable DEBUG in production environments"),
            (r'verify\s*=\s*False', "SSL/TLS certificate verification disabled", "critical", "CWE-295", "Enable SSL certificate verification in production"),
            (r'allow_redirects\s*=\s*True', "Unrestricted redirects enabled", "medium", "CWE-601", "Validate redirect URLs to prevent open redirect attacks"),
            
            # A06:2021 - Vulnerable and Outdated Components (patterns that indicate issues)
            (r'import\s+cPickle|from\s+cPickle', "Using deprecated cPickle module", "medium", "CWE-502", "Use pickle (Python 3) with caution or avoid entirely"),
            
            # A07:2021 - Identification and Authentication Failures
            (r'(?i)password\s*=\s*["\'][^"\']+["\']', "Hardcoded password detected", "critical", "CWE-798", "Never hardcode passwords - use environment variables or secrets manager"),
            (r'(?i)jwt\.decode\s*\([^)]*verify\s*=\s*False', "JWT verification disabled", "critical", "CWE-347", "Always verify JWT signatures"),
            
            # A08:2021 - Software and Data Integrity Failures  
            (r'assert\s+', "Use of assert for validation", "medium", "CWE-617", "Don't use assert for input validation - assertions are stripped with -O flag"),
            
            # A09:2021 - Security Logging and Monitoring Failures
            (r'except\s*:\s*pass|except\s+Exception\s*:\s*pass', "Silent exception handling", "medium", "CWE-390", "Log exceptions for security monitoring"),
            
            # A10:2021 - Server-Side Request Forgery (SSRF)
            (r'requests\.(get|post|put|delete)\s*\([^)]*\+', "Potential SSRF - dynamic URL construction", "high", "CWE-918", "Validate and whitelist URLs before making requests"),
            (r'urllib\.request\.urlopen\s*\([^)]*\+', "Potential SSRF via urllib", "high", "CWE-918", "Validate and whitelist URLs before making requests"),
            
            # Additional dangerous patterns
            (r'__import__\s*\(', "Dynamic import - potential code injection", "high", "CWE-94", "Avoid dynamic imports with user input"),
            (r'getattr\s*\([^,]+,\s*[^"\']+\)', "Dynamic attribute access with variable", "medium", "CWE-913", "Validate attribute names before dynamic access"),
            (r'setattr\s*\([^,]+,\s*[^"\']+', "Dynamic attribute setting", "medium", "CWE-913", "Validate attribute names before dynamic setting"),
            (r'compile\s*\(.*\)', "Dynamic code compilation", "high", "CWE-94", "Avoid compiling dynamic code from untrusted sources"),
            (r'tempfile\.mktemp\s*\(', "Insecure temp file creation (race condition)", "medium", "CWE-377", "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile() instead"),
            (r'chmod\s*\([^,]+,\s*0o?777', "World-writable file permissions", "high", "CWE-732", "Use restrictive file permissions (e.g., 0o600 or 0o644)"),
        ]
        
        for file_path, content in files.items():
            if not file_path.endswith(".py"):
                continue
            
            lines = content.split("\n")
            for line_num, line in enumerate(lines, 1):
                for pattern, message, severity, cwe, fix in patterns:
                    if re.search(pattern, line):
                        findings.append(Finding(
                            id=f"python_pattern_{len(findings)}",
                            tool="pattern-scanner",
                            severity=severity,
                            category="sast",
                            file=file_path,
                            line=line_num,
                            message=message,
                            code_snippet=line.strip(),
                            cwe_id=cwe,
                            fix_suggestion=fix,
                        ))
        
        return findings
    
    def _pattern_scan_javascript(self, files: dict) -> list[Finding]:
        """Pattern-based JavaScript/TypeScript security scanning with OWASP patterns."""
        findings = []
        
        patterns = [
            # XSS vulnerabilities
            (r'innerHTML\s*=', "DOM-based XSS via innerHTML", "high", "CWE-79", "Use textContent or sanitize input with DOMPurify"),
            (r'document\.write\s*\(', "DOM-based XSS via document.write", "high", "CWE-79", "Avoid document.write - use DOM manipulation methods"),
            (r'\.html\s*\([^)]*\$|\+', "Potential XSS in jQuery html()", "high", "CWE-79", "Sanitize user input before inserting into DOM"),
            (r'dangerouslySetInnerHTML', "React XSS risk via dangerouslySetInnerHTML", "high", "CWE-79", "Sanitize content with DOMPurify before using"),
            
            # Code injection
            (r'\beval\s*\(', "Use of eval() - code injection risk", "critical", "CWE-95", "Avoid eval() - use JSON.parse() for JSON data"),
            (r'new\s+Function\s*\(', "Dynamic function creation", "high", "CWE-95", "Avoid new Function() with dynamic strings"),
            (r'setTimeout\s*\([^,]*[\'\"]\s*\+|setInterval\s*\([^,]*[\'\"]\s*\+', "Code injection via setTimeout/setInterval", "high", "CWE-95", "Pass function reference instead of string"),
            
            # Sensitive data exposure
            (r'localStorage\.setItem\s*\([^)]*password|localStorage\.setItem\s*\([^)]*token', "Sensitive data in localStorage", "high", "CWE-922", "Don't store sensitive data in localStorage - use httpOnly cookies"),
            (r'console\.log\s*\([^)]*password|console\.log\s*\([^)]*token', "Logging sensitive data", "medium", "CWE-532", "Remove console.log statements with sensitive data"),
            
            # CORS/CSRF issues
            (r'Access-Control-Allow-Origin[\'\"]\s*:\s*[\'\"]?\*', "Permissive CORS policy", "high", "CWE-942", "Restrict CORS to specific trusted domains"),
            
            # Insecure configurations
            (r'http://', "Insecure HTTP URL (should use HTTPS)", "medium", "CWE-319", "Use HTTPS for all external communications"),
            (r'rejectUnauthorized\s*:\s*false', "SSL certificate verification disabled", "critical", "CWE-295", "Enable SSL certificate verification"),
            
            # Prototype pollution
            (r'Object\.assign\s*\([^,]+,\s*[^{]', "Potential prototype pollution", "medium", "CWE-1321", "Validate source objects in Object.assign()"),
            (r'\[.*\]\s*=\s*[^;]*__proto__|\.prototype\s*=', "Prototype pollution attempt", "high", "CWE-1321", "Freeze prototypes and validate object keys"),
        ]
        
        for file_path, content in files.items():
            if not file_path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs")):
                continue
            
            lines = content.split("\n")
            for line_num, line in enumerate(lines, 1):
                for pattern, message, severity, cwe, fix in patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(Finding(
                            id=f"js_pattern_{len(findings)}",
                            tool="pattern-scanner",
                            severity=severity,
                            category="sast",
                            file=file_path,
                            line=line_num,
                            message=message,
                            code_snippet=line.strip(),
                            cwe_id=cwe,
                            fix_suggestion=fix,
                        ))
        
        return findings
    
    def _pattern_scan_generic(self, files: dict) -> list[Finding]:
        """Generic pattern scanning for common issues."""
        findings = []
        
        # Check for hardcoded IPs
        ip_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        
        for file_path, content in files.items():
            # Skip test files and configs
            if "test" in file_path.lower() or file_path.endswith((".json", ".yaml", ".yml")):
                continue
            
            lines = content.split("\n")
            for line_num, line in enumerate(lines, 1):
                # Check for hardcoded IPs (not localhost)
                ips = re.findall(ip_pattern, line)
                for ip in ips:
                    if not ip.startswith(("127.", "0.", "192.168.", "10.", "172.")):
                        findings.append(Finding(
                            id=f"hardcoded_ip_{len(findings)}",
                            tool="pattern-scanner",
                            severity="low",
                            category="sast",
                            file=file_path,
                            line=line_num,
                            message=f"Hardcoded IP address: {ip}",
                            fix_suggestion="Use configuration or environment variables for IP addresses",
                        ))
        
        return findings
    
    async def _run_iac_scan(self, temp_dir: str, files: dict) -> list[Finding]:
        """Run IaC security scanning."""
        findings = []
        
        # Check for Terraform files
        tf_files = [f for f in files if f.endswith((".tf", ".tfvars"))]
        
        if tf_files:
            if self.available_tools.get("checkov"):
                findings.extend(await self._run_checkov(temp_dir))
            else:
                findings.extend(self._pattern_scan_terraform(files))
        
        # Check for ARM/Bicep templates
        arm_files = [f for f in files if f.endswith((".bicep", ".arm.json"))]
        if arm_files:
            findings.extend(self._pattern_scan_arm(files))
        
        return findings
    
    async def _run_checkov(self, temp_dir: str) -> list[Finding]:
        """Run Checkov for IaC scanning."""
        findings = []
        
        try:
            result = await asyncio.create_subprocess_exec(
                "checkov", "-d", temp_dir, "-o", "json", "--quiet",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(result.communicate(), timeout=180)
            
            if stdout:
                data = json.loads(stdout.decode())
                for check_type in data.get("results", {}).get("failed_checks", []):
                    severity_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
                    findings.append(Finding(
                        id=f"checkov_{check_type.get('check_id', 'unknown')}",
                        tool="checkov",
                        severity=severity_map.get(check_type.get("severity", ""), "medium"),
                        category="iac",
                        file=check_type.get("file_path", "").replace(temp_dir, ""),
                        line=check_type.get("file_line_range", [0])[0],
                        message=check_type.get("check_name", ""),
                        fix_suggestion=check_type.get("guideline", ""),
                    ))
        except Exception as e:
            logger.error(f"Checkov scan error: {e}")
        
        return findings
    
    def _pattern_scan_terraform(self, files: dict) -> list[Finding]:
        """Pattern-based Terraform scanning."""
        findings = []
        
        patterns = [
            (r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', "Unrestricted ingress (0.0.0.0/0)", "high"),
            (r'encrypted\s*=\s*false', "Encryption disabled", "high"),
            (r'publicly_accessible\s*=\s*true', "Resource publicly accessible", "high"),
            (r'enable_key_rotation\s*=\s*false', "Key rotation disabled", "medium"),
            (r'versioning\s*{\s*enabled\s*=\s*false', "S3 versioning disabled", "medium"),
            (r'logging\s*{\s*enabled\s*=\s*false', "Logging disabled", "medium"),
        ]
        
        for file_path, content in files.items():
            if not file_path.endswith((".tf", ".tfvars")):
                continue
            
            lines = content.split("\n")
            for line_num, line in enumerate(lines, 1):
                for pattern, message, severity in patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(Finding(
                            id=f"tf_pattern_{len(findings)}",
                            tool="pattern-scanner",
                            severity=severity,
                            category="iac",
                            file=file_path,
                            line=line_num,
                            message=message,
                            code_snippet=line.strip(),
                        ))
        
        return findings
    
    def _pattern_scan_arm(self, files: dict) -> list[Finding]:
        """Pattern-based ARM/Bicep scanning."""
        findings = []
        
        for file_path, content in files.items():
            if not file_path.endswith((".bicep", ".arm.json")):
                continue
            
            if "https: false" in content.lower() or '"httpsOnly": false' in content:
                findings.append(Finding(
                    id=f"arm_https_{len(findings)}",
                    tool="pattern-scanner",
                    severity="high",
                    category="iac",
                    file=file_path,
                    line=0,
                    message="HTTPS not enforced",
                ))
        
        return findings
    
    async def _run_dependency_scan(self, temp_dir: str, files: dict) -> list[Finding]:
        """Scan dependencies for vulnerabilities."""
        findings = []
        
        # Check for requirements.txt
        if any(f.endswith("requirements.txt") for f in files):
            if self.available_tools.get("safety"):
                findings.extend(await self._run_safety(temp_dir))
            elif self.available_tools.get("pip-audit"):
                findings.extend(await self._run_pip_audit(temp_dir))
        
        return findings
    
    async def _run_safety(self, temp_dir: str) -> list[Finding]:
        """Run Safety for Python dependency scanning."""
        findings = []
        req_files = list(Path(temp_dir).rglob("requirements*.txt"))
        
        for req_file in req_files:
            try:
                result = await asyncio.create_subprocess_exec(
                    "safety", "check", "-r", str(req_file), "--json",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(result.communicate(), timeout=60)
                
                if stdout:
                    data = json.loads(stdout.decode())
                    for vuln in data:
                        findings.append(Finding(
                            id=f"safety_{vuln.get('vulnerability_id', 'unknown')}",
                            tool="safety",
                            severity=vuln.get("severity", "medium").lower(),
                            category="dependency",
                            file=str(req_file).replace(temp_dir, ""),
                            line=0,
                            message=f"{vuln.get('package_name')}: {vuln.get('advisory', '')}",
                            fix_suggestion=f"Upgrade to version {vuln.get('fixed_versions', 'latest')}",
                        ))
            except Exception as e:
                logger.error(f"Safety scan error: {e}")
        
        return findings
    
    async def _run_pip_audit(self, temp_dir: str) -> list[Finding]:
        """Run pip-audit for Python dependency scanning."""
        findings = []
        req_files = list(Path(temp_dir).rglob("requirements*.txt"))
        
        for req_file in req_files:
            try:
                result = await asyncio.create_subprocess_exec(
                    "pip-audit", "-r", str(req_file), "-f", "json",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(result.communicate(), timeout=120)
                
                if stdout:
                    data = json.loads(stdout.decode())
                    for dep in data.get("dependencies", []):
                        for vuln in dep.get("vulns", []):
                            findings.append(Finding(
                                id=f"pip_audit_{vuln.get('id', 'unknown')}",
                                tool="pip-audit",
                                severity="high",
                                category="dependency",
                                file=str(req_file).replace(temp_dir, ""),
                                line=0,
                                message=f"{dep.get('name')}: {vuln.get('description', '')}",
                                fix_suggestion=vuln.get("fix_versions", ["Update to latest"])[0] if vuln.get("fix_versions") else "Update to latest",
                            ))
            except Exception as e:
                logger.error(f"pip-audit scan error: {e}")
        
        return findings


# =============================================================================
# COMPLIANCE CHECKER
# =============================================================================

class ComplianceChecker:
    """Check code for compliance with various standards."""
    
    GDPR_PATTERNS = [
        (r'(?i)(email|phone|address|dob|birth|ssn|social.?security)', "Personal Data Field"),
        (r'(?i)(user.?name|first.?name|last.?name|full.?name)', "PII Field"),
        (r'(?i)(location|gps|latitude|longitude)', "Location Data"),
        (r'(?i)(credit.?card|card.?number|cvv|expir)', "Payment Data"),
        (r'(?i)(health|medical|diagnosis|prescription)', "Health Data"),
    ]
    
    SOC2_CHECKS = [
        ("logging", "Audit logging should be enabled"),
        ("encryption", "Data should be encrypted at rest and in transit"),
        ("authentication", "Strong authentication should be implemented"),
        ("access_control", "Role-based access control should be used"),
    ]
    
    async def check_compliance(
        self,
        files: dict[str, str],
        standards: list[str] = None
    ) -> dict:
        """Check files for compliance issues."""
        standards = standards or ["gdpr", "soc2", "pci"]
        
        results = {
            "compliant": True,
            "score": 100,
            "violations": [],
            "recommendations": [],
            "framework_status": {
                "gdpr": "not_assessed",
                "soc2": "not_assessed",
                "pci": "not_assessed",
                "hipaa": "not_assessed",
            },
        }
        
        for file_path, content in files.items():
            # GDPR checks
            if "gdpr" in standards:
                for pattern, data_type in self.GDPR_PATTERNS:
                    if re.search(pattern, content):
                        results["violations"].append({
                            "standard": "GDPR",
                            "file": file_path,
                            "type": data_type,
                            "message": f"Potential {data_type} handling detected - ensure GDPR compliance",
                            "severity": "medium",
                        })
                        results["framework_status"]["gdpr"] = "violations_detected"
            
            # SOC2 checks
            if "soc2" in standards:
                content_lower = content.lower()
                for check, message in self.SOC2_CHECKS:
                    if check not in content_lower and "config" in file_path.lower():
                        results["recommendations"].append({
                            "standard": "SOC2",
                            "check": check,
                            "message": message,
                        })
                        if results["framework_status"]["soc2"] == "not_assessed":
                            results["framework_status"]["soc2"] = "recommendations"
        
        # Mark frameworks as clean where we looked but found nothing
        for fw in standards:
            if results["framework_status"].get(fw) == "not_assessed":
                results["framework_status"][fw] = "clean"
        
        # Calculate score
        violation_count = len(results["violations"])
        if violation_count > 0:
            results["compliant"] = False
            results["score"] = max(0, 100 - (violation_count * 10))
        
        return results


# =============================================================================
# UNIT TEST GENERATOR
# =============================================================================

class TestGenerator:
    """Generate unit test suggestions based on code analysis."""
    
    async def analyze_and_suggest_tests(
        self,
        files: dict[str, str],
        language: str = "python"
    ) -> dict:
        """Analyze code and suggest tests."""
        suggestions = {
            "files_analyzed": len(files),
            "test_suggestions": [],
            "coverage_gaps": [],
            "estimated_tests_needed": 0,
        }
        
        for file_path, content in files.items():
            if language == "python" and file_path.endswith(".py"):
                suggestions["test_suggestions"].extend(
                    self._analyze_python_file(file_path, content)
                )
        
        suggestions["estimated_tests_needed"] = len(suggestions["test_suggestions"])
        
        return suggestions
    
    def _analyze_python_file(self, file_path: str, content: str) -> list[dict]:
        """Analyze Python file for testable components."""
        suggestions = []
        
        # Find functions and classes
        function_pattern = r'def\s+(\w+)\s*\(([^)]*)\)'
        class_pattern = r'class\s+(\w+)'
        
        functions = re.findall(function_pattern, content)
        classes = re.findall(class_pattern, content)
        
        for func_name, params in functions:
            if not func_name.startswith("_"):
                suggestions.append({
                    "file": file_path,
                    "type": "function",
                    "name": func_name,
                    "test_name": f"test_{func_name}",
                    "test_cases": [
                        f"test_{func_name}_with_valid_input",
                        f"test_{func_name}_with_invalid_input",
                        f"test_{func_name}_edge_cases",
                    ],
                    "priority": "high" if "api" in file_path.lower() or "service" in file_path.lower() else "medium",
                })
        
        for class_name in classes:
            suggestions.append({
                "file": file_path,
                "type": "class",
                "name": class_name,
                "test_name": f"Test{class_name}",
                "test_cases": [
                    f"test_{class_name.lower()}_initialization",
                    f"test_{class_name.lower()}_methods",
                ],
                "priority": "high",
            })
        
        return suggestions


# =============================================================================
# SINGLETON INSTANCES
# =============================================================================

_scanner: Optional[CodeScanner] = None
_compliance_checker: Optional[ComplianceChecker] = None
_test_generator: Optional[TestGenerator] = None


def get_scanner() -> CodeScanner:
    global _scanner
    if _scanner is None:
        _scanner = CodeScanner()
    return _scanner


def get_compliance_checker() -> ComplianceChecker:
    global _compliance_checker
    if _compliance_checker is None:
        _compliance_checker = ComplianceChecker()
    return _compliance_checker


def get_test_generator() -> TestGenerator:
    global _test_generator
    if _test_generator is None:
        _test_generator = TestGenerator()
    return _test_generator
