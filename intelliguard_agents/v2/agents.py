from __future__ import annotations

import re
from dataclasses import asdict
from typing import Any, Dict

from intelliguard_agents.services.code_scanner import get_scanner, get_compliance_checker


def router_agent(files: Dict[str, str]) -> Dict[str, Any]:
    exts = {p.rsplit(".", 1)[-1].lower() for p in files if "." in p}
    run_infra = any(e in {"tf", "bicep", "yaml", "yml", "json"} for e in exts)
    run_dependency = any(
        name.endswith(("requirements.txt", "package-lock.json", "poetry.lock", "pyproject.toml"))
        for name in files
    )
    return {
        "selected_agents": [
            "code_quality",
            "security_scanner",
            "compliance",
            "pipeline_hygiene",
            "infrastructure" if run_infra else None,
            "dependency" if run_dependency else None,
        ],
        "context": {"file_extensions": sorted(exts)},
    }


async def code_quality_agent(files: Dict[str, str]) -> Dict[str, Any]:
    long_lines = 0
    todo_count = 0
    duplicated_imports = 0
    for content in files.values():
        imports_seen = set()
        for line in content.splitlines():
            if len(line) > 140:
                long_lines += 1
            if "TODO" in line or "FIXME" in line:
                todo_count += 1
            if line.startswith("import ") or line.startswith("from "):
                if line in imports_seen:
                    duplicated_imports += 1
                imports_seen.add(line)

    penalty = min(70, long_lines * 0.2 + todo_count * 0.5 + duplicated_imports * 1.5)
    score = int(max(30, 100 - penalty))
    observations = [
        f"Long lines detected: {long_lines}",
        f"TODO/FIXME markers: {todo_count}",
        f"Duplicate imports detected: {duplicated_imports}",
    ]
    return {"agent": "code_quality", "score": score, "observations": observations}


async def security_scanner_agent(files: Dict[str, str]) -> Dict[str, Any]:
    scanner = get_scanner()
    result = await scanner.scan_code(files, scan_types=["sast", "secrets", "iac"])
    findings = [asdict(f) for f in result.findings]
    crit = result.critical_count
    high = result.high_count
    med = result.medium_count
    low = result.low_count
    penalty = min(95, crit * 25 + high * 10 + med * 4 + low * 1)
    score = int(max(5, 100 - penalty))
    return {
        "agent": "security_scanner",
        "score": score,
        "summary": {"critical": crit, "high": high, "medium": med, "low": low},
        "findings": findings,
        "observations": [
            f"Detected {len(findings)} total security findings.",
            "Security score penalizes critical/high findings more heavily.",
        ],
    }


async def compliance_agent(files: Dict[str, str]) -> Dict[str, Any]:
    checker = get_compliance_checker()
    result = await checker.check_compliance(files, standards=["soc2", "hipaa", "pci", "gdpr"])
    score = int(result.get("score", 0))
    return {
        "agent": "compliance",
        "score": score,
        "framework_status": result.get("framework_status", {}),
        "violations": result.get("violations", []),
        "observations": [
            f"Compliance checker score: {score}",
            f"Violations detected: {len(result.get('violations', []))}",
        ],
    }


async def dependency_agent(files: Dict[str, str]) -> Dict[str, Any]:
    scanner = get_scanner()
    result = await scanner.scan_code(files, scan_types=["dependencies"])
    findings = [asdict(f) for f in result.findings if f.category == "dependency"]
    high = len([f for f in findings if str(f.get("severity", "")).lower() in {"critical", "high"}])
    score = int(max(20, 100 - min(80, high * 15 + len(findings) * 5)))
    return {
        "agent": "dependency",
        "score": score,
        "findings": findings,
        "observations": [
            f"Dependency findings: {len(findings)}",
            f"High/critical dependency findings: {high}",
        ],
    }


async def pipeline_hygiene_agent(files: Dict[str, str]) -> Dict[str, Any]:
    yaml_files = {k: v for k, v in files.items() if k.endswith((".yml", ".yaml"))}
    warnings = []
    patterns = [
        (r"(?i)curl.+\|\s*bash", "Pipeline executes remote script via curl|bash."),
        (r"(?i)persistCredentials\s*:\s*true", "persistCredentials=true may overexpose credentials."),
        (r"(?i)allowScriptsAuthAccessOption\s*:\s*true", "Script auth access enabled in pipeline."),
    ]
    for path, content in yaml_files.items():
        for regex, msg in patterns:
            if re.search(regex, content):
                warnings.append({"file": path, "message": msg})
    score = int(max(30, 100 - min(70, len(warnings) * 12)))
    return {
        "agent": "pipeline_hygiene",
        "score": score,
        "warnings": warnings,
        "observations": [f"Pipeline warnings detected: {len(warnings)}"],
    }


async def infrastructure_agent(files: Dict[str, str]) -> Dict[str, Any]:
    scanner = get_scanner()
    result = await scanner.scan_code(files, scan_types=["iac"])
    findings = [asdict(f) for f in result.findings if f.category == "iac"]
    high = len([f for f in findings if str(f.get("severity", "")).lower() in {"critical", "high"}])
    score = int(max(20, 100 - min(80, high * 12 + len(findings) * 4)))
    return {
        "agent": "infrastructure",
        "score": score,
        "findings": findings,
        "observations": [f"IaC/infrastructure findings: {len(findings)}"],
    }

