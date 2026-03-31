from __future__ import annotations

from typing import Dict, Optional


AGENT_WEIGHTS: Dict[str, float] = {
    "code_quality": 0.20,
    "security_scanner": 0.25,
    "compliance": 0.15,
    "dependency": 0.20,
    "pipeline_hygiene": 0.10,
    "infrastructure": 0.10,
}


def weighted_score(agent_scores: Dict[str, float], active_weights: Optional[Dict[str, float]] = None) -> int:
    weights = active_weights or AGENT_WEIGHTS
    if not weights:
        return 0
    weight_sum = sum(float(w) for w in weights.values())
    if weight_sum <= 0:
        return 0
    total = 0.0
    for agent_name, weight in weights.items():
        normalized = float(weight) / weight_sum
        total += max(0.0, min(100.0, float(agent_scores.get(agent_name, 0.0)))) * normalized
    return int(round(total))


def gate_from_risk(overall_score: int, critical: int, high: int) -> str:
    if critical > 0:
        return "BLOCK"
    if high > 0:
        return "WARN"
    if overall_score < 60:
        return "BLOCK"
    if overall_score < 80:
        return "WARN"
    return "PASS"

