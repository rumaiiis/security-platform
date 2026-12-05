"""Detection gaps to threat hunt hypothesis generator."""

from dataclasses import dataclass, field

from security_platform.connectors.detection import DetectionConnector, GapAnalysis
from security_platform.connectors.threat_hunting import ThreatHuntingConnector, HuntPlan


@dataclass
class HuntFromGapsResult:
    gap_analysis: GapAnalysis | None = None
    hunt_plan: HuntPlan | None = None
    pipeline_steps: list[dict[str, str]] = field(default_factory=list)


class HuntFromGapsWorkflow:
    """Find detection gaps and generate threat hunt hypotheses."""

    def __init__(self) -> None:
        self.detection = DetectionConnector()
        self.hunting = ThreatHuntingConnector()

    def run(self, demo: bool = True) -> HuntFromGapsResult:
        result = HuntFromGapsResult()

        result.pipeline_steps.append({"step": "Gap Analysis", "status": "running"})
        result.gap_analysis = self.detection.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{result.gap_analysis.coverage_pct}% coverage, "
            f"{result.gap_analysis.uncovered} gaps"
        )

        result.pipeline_steps.append({"step": "Hypothesis Generation", "status": "running"})
        result.hunt_plan = self.hunting.run_demo(result.gap_analysis.gaps)
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{result.hunt_plan.hunts_generated} hypotheses generated"
        )

        return result
