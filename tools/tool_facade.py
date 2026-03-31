from __future__ import annotations

from dataclasses import dataclass

from intelliguard_agents.models import Finding


@dataclass
class SecurityToolFacade:
    """Thin adapter point for Semgrep/Trivy/TruffleHog integrations.

    Current implementation is a deterministic placeholder so the orchestration
    remains testable and clutter-free. Replace method bodies with real command
    runners when wiring external scanners.
    """

    def semgrep_scan(self, changed_files: list[str]) -> list[Finding]:
        python_files = [f for f in changed_files if f.endswith(".py")]
        if not python_files:
            return []
        return [
            Finding(
                type="sast",
                severity="medium",
                file=python_files[0],
                message="Semgrep-style rule match: validate untrusted input",
                fix_hint="Add validation and sanitization at API boundary",
                auto_fixable=False,
            )
        ]

    def secret_scan(self, changed_files: list[str]) -> list[Finding]:
        suspicious = [f for f in changed_files if any(t in f.lower() for t in ["config", "secret", ".env", "key"])]
        if not suspicious:
            return []
        return [
            Finding(
                type="secrets",
                severity="critical",
                file=suspicious[0],
                message="Potential hardcoded secret pattern detected",
                fix_hint="Move credentials to Azure Key Vault and rotate exposed keys",
                auto_fixable=False,
            )
        ]


@dataclass
class CostToolFacade:
    """Adapter point for Infracost / pricing calculators."""

    def estimate_iac_delta(self, changed_files: list[str]) -> float:
        iac_files = [f for f in changed_files if f.endswith((".tf", ".bicep", ".json"))]
        return float(len(iac_files) * 350)
