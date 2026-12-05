"""Connector for supply-chain-analyzer."""

from dataclasses import dataclass, field


@dataclass
class DependencyFinding:
    package: str
    finding_type: str  # typosquat, maintainer_change, abandoned, vulnerability, license
    severity: str
    description: str
    recommendation: str


@dataclass
class SupplyChainResult:
    total_packages: int = 0
    findings: list[DependencyFinding] = field(default_factory=list)
    risk_score: float = 0.0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0


class SupplyChainConnector:
    """Interface to supply-chain-analyzer."""

    def run_demo(self) -> SupplyChainResult:
        findings = [
            DependencyFinding("requets", "typosquat", "critical",
                              "Possible typosquat of 'requests' (edit distance 1)",
                              "Verify package name, replace with 'requests' if unintentional"),
            DependencyFinding("python-docx", "maintainer_change", "high",
                              "Package maintainer changed 2 weeks ago, new maintainer has 0 prior packages",
                              "Review recent releases, pin to last known-good version"),
            DependencyFinding("flask-cors", "abandoned", "medium",
                              "No releases in 18 months, 45 open issues, CI failing",
                              "Evaluate alternatives or fork if critical dependency"),
            DependencyFinding("pillow", "vulnerability", "high",
                              "CVE-2026-XXXXX: heap buffer overflow in TIFF decoder (CVSS 8.1)",
                              "Upgrade to pillow >= 10.4.1"),
            DependencyFinding("pygments", "vulnerability", "medium",
                              "CVE-2026-YYYYY: ReDoS in LaTeX lexer (CVSS 5.3)",
                              "Upgrade to pygments >= 2.18.1"),
            DependencyFinding("gpl-library", "license", "high",
                              "GPL-3.0 license incompatible with project MIT license",
                              "Replace with MIT/BSD-licensed alternative"),
        ]

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            severity_counts[f.severity] += 1

        risk = min(100, sum(
            40 if f.severity == "critical" else
            20 if f.severity == "high" else
            10 if f.severity == "medium" else 5
            for f in findings
        ))

        return SupplyChainResult(
            total_packages=24,
            findings=findings,
            risk_score=min(risk, 100),
            critical_count=severity_counts["critical"],
            high_count=severity_counts["high"],
            medium_count=severity_counts["medium"],
            low_count=severity_counts["low"],
        )
