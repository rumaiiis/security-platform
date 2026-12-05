"""Unified security posture dashboard from all tools."""

from dataclasses import dataclass, field
from datetime import datetime, timezone

from security_platform.workflows.full_assessment import FullAssessmentWorkflow, FullAssessmentResult
from security_platform.connectors.attack_sim import AttackSimConnector


@dataclass
class PostureFinding:
    domain: str
    severity: str
    title: str
    source_tool: str
    remediation: str


@dataclass
class PostureDashboardResult:
    assessment: FullAssessmentResult | None = None
    detection_coverage: float = 0.0
    top_findings: list[PostureFinding] = field(default_factory=list)
    timestamp: str = ""
    pipeline_steps: list[dict[str, str]] = field(default_factory=list)


class PostureDashboardWorkflow:
    """Aggregate results from all tools into a single executive dashboard."""

    def __init__(self) -> None:
        self.assessment = FullAssessmentWorkflow()
        self.attack_sim = AttackSimConnector()

    def run(self, demo: bool = True) -> PostureDashboardResult:
        result = PostureDashboardResult()
        result.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        result.pipeline_steps.append({"step": "Full Assessment", "status": "running"})
        result.assessment = self.assessment.run(demo=demo)
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"Overall: {result.assessment.overall_grade} "
            f"({result.assessment.overall_score}%)"
        )

        result.pipeline_steps.append({"step": "Detection Coverage", "status": "running"})
        attack_result = self.attack_sim.run_demo()
        result.detection_coverage = attack_result.detection_rate
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = f"{result.detection_coverage}% coverage"

        result.pipeline_steps.append({"step": "Finding Aggregation", "status": "running"})

        if result.assessment.ad_result:
            for f in result.assessment.ad_result.findings:
                if f.severity in ("critical", "high"):
                    result.top_findings.append(PostureFinding(
                        "Identity", f.severity, f.title, "ad-security-auditor", f.remediation))

        if result.assessment.supply_chain_result:
            for f in result.assessment.supply_chain_result.findings:
                if f.severity in ("critical", "high"):
                    result.top_findings.append(PostureFinding(
                        "Supply Chain", f.severity, f.description, "supply-chain-analyzer", f.recommendation))

        if result.assessment.llm_result:
            for f in result.assessment.llm_result.findings:
                if f.severity in ("critical", "high") and f.result == "fail":
                    result.top_findings.append(PostureFinding(
                        "AI", f.severity, f.test_name, "llm-security-scanner", f.description))

        if result.assessment.ransomware_result:
            for gap in result.assessment.ransomware_result.critical_gaps:
                result.top_findings.append(PostureFinding(
                    "Endpoint", "high", gap, "ransomware-readiness-assessor",
                    "Address this gap in ransomware readiness"))

        result.top_findings.sort(
            key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4))
        result.top_findings = result.top_findings[:10]

        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = f"{len(result.top_findings)} priority findings"

        return result
