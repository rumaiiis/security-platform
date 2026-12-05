"""Attack simulation to detection gap closure pipeline."""

from dataclasses import dataclass, field

from security_platform.connectors.attack_sim import AttackSimConnector, AttackSimResult
from security_platform.connectors.detection import DetectionConnector, GapAnalysis


@dataclass
class AttackToDetectResult:
    attack_result: AttackSimResult | None = None
    gap_analysis: GapAnalysis | None = None
    new_rules_suggested: list[dict[str, str]] = field(default_factory=list)
    pipeline_steps: list[dict[str, str]] = field(default_factory=list)


class AttackToDetectWorkflow:
    """Run attack sim, analyze detection gaps, suggest new rules."""

    def __init__(self) -> None:
        self.attack_sim = AttackSimConnector()
        self.detection = DetectionConnector()

    def run(self, demo: bool = True) -> AttackToDetectResult:
        result = AttackToDetectResult()

        result.pipeline_steps.append({"step": "Attack Simulation", "status": "running"})
        result.attack_result = self.attack_sim.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{result.attack_result.total} techniques, "
            f"{result.attack_result.detection_rate}% detected"
        )

        result.pipeline_steps.append({"step": "Gap Analysis", "status": "running"})
        result.gap_analysis = self.detection.run_demo(result.attack_result.gaps)
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{result.gap_analysis.uncovered} uncovered techniques"
        )

        result.pipeline_steps.append({"step": "Rule Generation", "status": "running"})
        for gap_id in result.gap_analysis.gaps[:5]:
            matching = [
                t for t in result.attack_result.techniques
                if t.technique_id == gap_id
            ]
            if matching:
                tech = matching[0]
                result.new_rules_suggested.append({
                    "technique_id": gap_id,
                    "name": tech.name,
                    "tactic": tech.tactic,
                    "suggested_rule": f"sigma_rule_{gap_id.lower().replace('.', '_')}.yml",
                    "priority": "high" if tech.risk_level == "High" else "medium",
                })
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{len(result.new_rules_suggested)} rules suggested"
        )

        return result
