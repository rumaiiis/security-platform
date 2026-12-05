"""Connector for ransomware-readiness-assessor."""

from dataclasses import dataclass, field


@dataclass
class ReadinessCategory:
    name: str
    score: float  # 0-100
    weight: float
    checks_passed: int
    checks_total: int
    top_gap: str


@dataclass
class RansomwareResult:
    categories: list[ReadinessCategory] = field(default_factory=list)
    overall_score: float = 0.0
    maturity_level: str = ""
    critical_gaps: list[str] = field(default_factory=list)


class RansomwareConnector:
    """Interface to ransomware-readiness-assessor."""

    def run_demo(self) -> RansomwareResult:
        categories = [
            ReadinessCategory("Backup & Recovery", 75.0, 0.25, 9, 12, "No immutable backup storage"),
            ReadinessCategory("Network Segmentation", 60.0, 0.15, 6, 10, "Admin network not isolated"),
            ReadinessCategory("Endpoint Protection", 80.0, 0.15, 8, 10, "No application whitelisting"),
            ReadinessCategory("Identity & Access", 70.0, 0.15, 7, 10, "No JIT admin access"),
            ReadinessCategory("Incident Response", 62.5, 0.12, 5, 8, "No ransomware-specific playbook"),
            ReadinessCategory("Recovery Procedures", 50.0, 0.10, 4, 8, "No full restore drill conducted"),
            ReadinessCategory("Security Awareness", 66.7, 0.04, 4, 6, "No social engineering testing"),
            ReadinessCategory("Governance & Policy", 50.0, 0.04, 3, 6, "No ransomware payment policy"),
        ]

        overall = sum(c.score * c.weight for c in categories)
        level = (
            "Strong" if overall >= 86 else
            "Good" if overall >= 71 else
            "Moderate" if overall >= 51 else
            "Low" if overall >= 26 else
            "Critical"
        )

        gaps = [c.top_gap for c in categories if c.score < 70]

        return RansomwareResult(
            categories=categories,
            overall_score=round(overall, 1),
            maturity_level=level,
            critical_gaps=gaps,
        )
