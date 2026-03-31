from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AppSettings:
    app_name: str = "IntelliGuard 360 Orchestrator"
    version: str = "2.0.0"
    log_level: str = "INFO"
    risk_threshold: str = "high"
    test_min_coverage: int = 75
    iac_cost_threshold_usd: float = 1000.0
    enable_telemetry: bool = True
    prompts_dir: str = "prompts"

    @staticmethod
    def from_env() -> "AppSettings":
        return AppSettings(
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            risk_threshold=os.getenv("RISK_THRESHOLD", "high"),
            test_min_coverage=int(os.getenv("TEST_MIN_COVERAGE", "75")),
            iac_cost_threshold_usd=float(os.getenv("IAC_COST_THRESHOLD_USD", "1000")),
            enable_telemetry=os.getenv("ENABLE_TELEMETRY", "true").lower() == "true",
            prompts_dir=os.getenv("PROMPTS_DIR", "prompts"),
        )
