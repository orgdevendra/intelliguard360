from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import asdict
from datetime import datetime
from typing import Any, Dict, Optional

from intelliguard_agents.agentic_tools import analyze_findings
from intelliguard_agents.services.ado_service import ADOConfig, ADOService, parse_ado_url
from .agents import (
    router_agent,
    code_quality_agent,
    security_scanner_agent,
    compliance_agent,
    dependency_agent,
    pipeline_hygiene_agent,
    infrastructure_agent,
)
from .scoring import weighted_score, gate_from_risk


def _detect_missing_tests(files: Dict[str, str]) -> list[dict]:
    """
    Lightweight test-gap detector:
    - discover Python functions in non-test files
    - check whether test files reference test_<function> or function name
    """
    app_functions: list[tuple[str, str]] = []
    test_text_parts: list[str] = []

    for path, content in files.items():
        lower = path.lower()
        is_test_file = any(token in lower for token in ["/tests/", "\\tests\\", "test_", "_test"])
        if path.endswith(".py") and not is_test_file:
            for match in re.finditer(r"^\s*def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", content, flags=re.MULTILINE):
                fn_name = match.group(1)
                if fn_name.startswith("_"):
                    continue
                app_functions.append((path, fn_name))
        elif path.endswith(".py") and is_test_file:
            test_text_parts.append(content.lower())

    all_test_text = "\n".join(test_text_parts)
    missing: list[dict] = []
    for file_path, fn_name in app_functions:
        expected_name = f"test_{fn_name}".lower()
        if expected_name not in all_test_text and fn_name.lower() not in all_test_text:
            missing.append({
                "type": "missing_test_case",
                "function": fn_name,
                "file": file_path,
                "message": f"Function '{fn_name}' may not have a corresponding test case.",
                "suggestion": (
                    f"Add tests for '{fn_name}' in a test module for {os.path.basename(file_path)} "
                    f"(e.g., test_{fn_name}_success, test_{fn_name}_edge_cases)."
                ),
            })

    return missing


def _severity_penalty(findings: list[dict]) -> int:
    weights = {"critical": 20, "high": 10, "medium": 4, "low": 1, "informational": 0}
    return sum(weights.get(str(f.get("severity", "low")).lower(), 1) for f in findings)


async def run_v2_workflow(
    repo_url: str,
    branch: str = "main",
    pr_id: Optional[int] = None,
    pat_token: Optional[str] = None,
) -> Dict[str, Any]:
    org, project, repo_name = parse_ado_url(repo_url)
    if not org or not repo_name:
        return {
            "repo_name": repo_url,
            "branch": branch,
            "pr_id": pr_id,
            "files_scanned": 0,
            "scan_id": "v2-invalid-url",
            "timestamp": datetime.now().isoformat(),
            "findings": [],
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0, "total_findings": 0},
            "overall_score": 0,
            "risk_level": "LOW",
            "deployment_decision": "BLOCK",
            "recommendations": ["Invalid ADO repo URL format."],
            "agent_results": {},
            "agent_trace": {"mode": "agentic-v2", "steps": []},
        }

    effective_pat = pat_token or os.getenv("ADO_PAT_TOKEN", "")
    ado = ADOService(ADOConfig(organization=org, project=project, pat_token=effective_pat))
    try:
        if pr_id:
            _, file_contents = await ado.fetch_pr_files_for_scan(repo_name, pr_id, project=project)
            files = {p: fc.content for p, fc in file_contents.items()}
        else:
            file_contents = await ado.fetch_files_for_scan(repo_name, branch=branch, project=project)
            files = {p: fc.content for p, fc in file_contents.items()}
    finally:
        await ado.close()

    route = router_agent(files)
    selected = [a for a in route.get("selected_agents", []) if a]

    tasks = []
    if "code_quality" in selected:
        tasks.append(code_quality_agent(files))
    if "security_scanner" in selected:
        tasks.append(security_scanner_agent(files))
    if "compliance" in selected:
        tasks.append(compliance_agent(files))
    if "dependency" in selected:
        tasks.append(dependency_agent(files))
    if "pipeline_hygiene" in selected:
        tasks.append(pipeline_hygiene_agent(files))
    if "infrastructure" in selected:
        tasks.append(infrastructure_agent(files))

    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    agent_results: Dict[str, Any] = {}
    for r in raw_results:
        if isinstance(r, Exception):
            continue
        agent_results[r["agent"]] = r

    security_findings = agent_results.get("security_scanner", {}).get("findings", [])
    infra_findings = agent_results.get("infrastructure", {}).get("findings", [])
    dep_findings = agent_results.get("dependency", {}).get("findings", [])
    findings = security_findings + [f for f in infra_findings if f not in security_findings] + dep_findings
    missing_test_cases = _detect_missing_tests(files)
    test_gap_findings = [
        {
            "id": f"test_gap_{idx}",
            "tool": "test-gap-detector",
            "severity": "low",
            "category": "test_coverage",
            "file": item["file"],
            "line": 1,
            "message": item["message"],
            "code_snippet": "",
            "cwe_id": "",
            "fix_suggestion": item["suggestion"],
            "confidence": "medium",
        }
        for idx, item in enumerate(missing_test_cases)
    ]
    findings.extend(test_gap_findings)

    critical = len([f for f in findings if str(f.get("severity", "")).lower() == "critical"])
    high = len([f for f in findings if str(f.get("severity", "")).lower() == "high"])
    medium = len([f for f in findings if str(f.get("severity", "")).lower() == "medium"])
    low = len([f for f in findings if str(f.get("severity", "")).lower() == "low"])

    weights = {
        "code_quality": 20,
        "security_scanner": 25,
        "compliance": 15,
        "dependency": 20,
        "pipeline_hygiene": 10,
        "infrastructure": 10,
    }
    # Derive agent scorecard from concrete analysis outputs (findings, warnings, violations).
    agent_scorecard: Dict[str, Dict[str, Any]] = {}

    if "security_scanner" in agent_results:
        sec_findings = agent_results["security_scanner"].get("findings", [])
        score = max(0, 100 - min(95, _severity_penalty(sec_findings)))
        agent_scorecard["security_scanner"] = {
            "score": float(score),
            "weight_percent": float(weights["security_scanner"]),
            "weighted_contribution": round(score * weights["security_scanner"] / 100.0, 2),
            "analyzed_items": len(sec_findings),
            "rationale": f"Based on {len(sec_findings)} security findings and severity-weighted penalty.",
        }

    if "infrastructure" in agent_results:
        infra_findings = agent_results["infrastructure"].get("findings", [])
        score = max(0, 100 - min(90, _severity_penalty(infra_findings)))
        agent_scorecard["infrastructure"] = {
            "score": float(score),
            "weight_percent": float(weights["infrastructure"]),
            "weighted_contribution": round(score * weights["infrastructure"] / 100.0, 2),
            "analyzed_items": len(infra_findings),
            "rationale": f"Derived from {len(infra_findings)} IaC/infrastructure findings.",
        }

    if "dependency" in agent_results:
        dep_findings = agent_results["dependency"].get("findings", [])
        score = max(0, 100 - min(90, _severity_penalty(dep_findings)))
        agent_scorecard["dependency"] = {
            "score": float(score),
            "weight_percent": float(weights["dependency"]),
            "weighted_contribution": round(score * weights["dependency"] / 100.0, 2),
            "analyzed_items": len(dep_findings),
            "rationale": f"Derived from {len(dep_findings)} dependency vulnerability findings.",
        }

    if "compliance" in agent_results:
        comp_data = agent_results["compliance"]
        violations = comp_data.get("violations", [])
        base = float(comp_data.get("score", 100))
        score = max(0, min(100, base - len(violations) * 2))
        agent_scorecard["compliance"] = {
            "score": float(score),
            "weight_percent": float(weights["compliance"]),
            "weighted_contribution": round(score * weights["compliance"] / 100.0, 2),
            "analyzed_items": len(violations),
            "rationale": f"Compliance score adjusted by {len(violations)} detected violations.",
        }

    if "pipeline_hygiene" in agent_results:
        warn = agent_results["pipeline_hygiene"].get("warnings", [])
        score = max(0, 100 - min(70, len(warn) * 12))
        agent_scorecard["pipeline_hygiene"] = {
            "score": float(score),
            "weight_percent": float(weights["pipeline_hygiene"]),
            "weighted_contribution": round(score * weights["pipeline_hygiene"] / 100.0, 2),
            "analyzed_items": len(warn),
            "rationale": f"Derived from {len(warn)} pipeline hygiene warnings.",
        }

    if "code_quality" in agent_results:
        obs = agent_results["code_quality"].get("observations", [])
        # Keep quality score from agent output but present as analyzed, rationale-backed signal.
        score = float(agent_results["code_quality"].get("score", 0))
        agent_scorecard["code_quality"] = {
            "score": float(score),
            "weight_percent": float(weights["code_quality"]),
            "weighted_contribution": round(score * weights["code_quality"] / 100.0, 2),
            "analyzed_items": len(obs),
            "rationale": "Derived from static quality signals (long lines, TODO/FIXME, duplicate imports).",
        }

    agent_scores = {name: card["score"] for name, card in agent_scorecard.items()}
    active_weights = {name: value for name, value in weights.items() if name in agent_scorecard}
    overall = weighted_score(agent_scores, active_weights=active_weights)
    gate = gate_from_risk(overall, critical, high)
    risk_level = "CRITICAL" if overall < 40 else "HIGH" if overall < 60 else "MEDIUM" if overall < 80 else "LOW"

    ai_analysis_text = await analyze_findings(findings=findings, repo_name=repo_name)
    try:
        import json
        ai_analysis = json.loads(ai_analysis_text)
    except Exception:
        ai_analysis = {"recommendation": "Unable to parse AI analysis", "pipeline_gate": gate.lower()}

    recommendations = [
        ai_analysis.get("recommendation", "Prioritize critical/high findings and rerun scan."),
        "Address dependency and infrastructure findings in sprint-level remediation plans.",
        "Enable deployment gate enforcement based on weighted score and critical findings.",
    ]

    report = {
        "repo_name": repo_name,
        "branch": branch,
        "pr_id": pr_id,
        "files_scanned": len(files),
        "scan_id": f"v2-{repo_name}-{branch}-{datetime.now().strftime('%Y%m%d%H%M%S')}",
        "timestamp": datetime.now().isoformat(),
        "duration_seconds": None,
        "findings": findings,
        "summary": {
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "informational": 0,
            "total_findings": len(findings),
        },
        "overall_score": overall,
        "risk_score": 100 - overall,
        "risk_level": risk_level,
        "deployment_decision": gate,
        "compliance": agent_results.get("compliance", {}).get("framework_status", {}),
        "test_suggestions": missing_test_cases[:50],
        "recommendations": recommendations,
        "agent_results": agent_results,
        "agent_scorecard": agent_scorecard,
        "ai_analysis": ai_analysis,
        "agent_trace": {
            "mode": "agentic-v2",
            "router_selection": selected,
            "steps": [
                {
                    "agent": "RouterAgent",
                    "activity": "Selected specialized agents based on repository context.",
                    "tools_called": [],
                },
                *[
                    {
                        "agent": f"{name}Agent",
                        "activity": "Executed specialist tool chain and emitted structured result.",
                        "score": agent_scores.get(name, 0),
                        "findings_count": len(agent_results.get(name, {}).get("findings", [])),
                        "observations_count": len(agent_results.get(name, {}).get("observations", [])),
                        "tools_called": [],
                    }
                    for name in selected
                ],
                {
                    "agent": "RiskAssessmentAgent",
                    "activity": "Computed weighted score, risk level, gate decision, and final recommendations.",
                    "tools_called": ["weighted_score", "analyze_findings"],
                },
            ],
            "weights": {k: f"{v}%" for k, v in weights.items()},
            "agent_scores": agent_scores,
            "agent_scorecard": agent_scorecard,
            "overall_score": overall,
            "deployment_decision": gate.lower(),
            "payload_parsed": True,
        },
    }

    # Persist v2 execution traces for offline analysis.
    try:
        logs_dir = os.path.join(os.getcwd(), "logs")
        os.makedirs(logs_dir, exist_ok=True)
        trace_file = os.path.join(logs_dir, "agentic_v2_traces.jsonl")
        with open(trace_file, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "timestamp": datetime.now().isoformat(),
                "scan_id": report["scan_id"],
                "repo_name": repo_name,
                "agent_trace": report.get("agent_trace", {}),
                "agent_scorecard": report.get("agent_scorecard", {}),
            }) + "\n")
        report["trace_log_path"] = trace_file
    except Exception:
        pass

    return report

