"""Combined security assessment across multiple domains."""

from dataclasses import dataclass, field

from security_platform.connectors.ad_audit import ADConnector, ADResult
from security_platform.connectors.ransomware import RansomwareConnector, RansomwareResult
from security_platform.connectors.supply_chain import SupplyChainConnector, SupplyChainResult
from security_platform.connectors.llm_scanner import LLMConnector, LLMResult
from security_platform.config import DOMAIN_WEIGHTS


@dataclass
class DomainScore:
    domain: str
    score: float
    weight: float
    weighted_score: float
    finding_count: int
    critical_count: int


@dataclass
class FullAssessmentResult:
    ad_result: ADResult | None = None
    ransomware_result: RansomwareResult | None = None
    supply_chain_result: SupplyChainResult | None = None
    llm_result: LLMResult | None = None
    domain_scores: list[DomainScore] = field(default_factory=list)
    overall_score: float = 0.0
    overall_grade: str = "F"
    pipeline_steps: list[dict[str, str]] = field(default_factory=list)


class FullAssessmentWorkflow:
    """Run AD audit, ransomware readiness, supply chain, and LLM security assessments."""

    def __init__(self) -> None:
        self.ad = ADConnector()
        self.ransomware = RansomwareConnector()
        self.supply_chain = SupplyChainConnector()
        self.llm = LLMConnector()

    def run(self, demo: bool = True) -> FullAssessmentResult:
        result = FullAssessmentResult()

        result.pipeline_steps.append({"step": "AD Security Audit", "status": "running"})
        result.ad_result = self.ad.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = f"Grade: {result.ad_result.grade} ({result.ad_result.score}%)"

        result.pipeline_steps.append({"step": "Ransomware Readiness", "status": "running"})
        result.ransomware_result = self.ransomware.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{result.ransomware_result.maturity_level} "
            f"({result.ransomware_result.overall_score}%)"
        )

        result.pipeline_steps.append({"step": "Supply Chain Analysis", "status": "running"})
        result.supply_chain_result = self.supply_chain.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{len(result.supply_chain_result.findings)} findings"
        )

        result.pipeline_steps.append({"step": "LLM Security Scan", "status": "running"})
        result.llm_result = self.llm.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = f"Score: {result.llm_result.security_score}%"

        sc_score = max(0, 100 - result.supply_chain_result.risk_score)

        scores = [
            DomainScore("Identity", result.ad_result.score, DOMAIN_WEIGHTS["identity"],
                        round(result.ad_result.score * DOMAIN_WEIGHTS["identity"], 1),
                        result.ad_result.failed,
                        sum(1 for f in result.ad_result.findings if f.severity == "critical")),
            DomainScore("Network", result.ransomware_result.overall_score * 0.8,
                        DOMAIN_WEIGHTS["network"],
                        round(result.ransomware_result.overall_score * 0.8 * DOMAIN_WEIGHTS["network"], 1),
                        len(result.ransomware_result.critical_gaps), 0),
            DomainScore("Endpoint", result.ransomware_result.overall_score,
                        DOMAIN_WEIGHTS["endpoint"],
                        round(result.ransomware_result.overall_score * DOMAIN_WEIGHTS["endpoint"], 1),
                        0, 0),
            DomainScore("Cloud", 72.0, DOMAIN_WEIGHTS["cloud"],
                        round(72.0 * DOMAIN_WEIGHTS["cloud"], 1), 0, 0),
            DomainScore("Supply Chain", sc_score, DOMAIN_WEIGHTS["supply_chain"],
                        round(sc_score * DOMAIN_WEIGHTS["supply_chain"], 1),
                        len(result.supply_chain_result.findings),
                        result.supply_chain_result.critical_count),
            DomainScore("AI", result.llm_result.security_score, DOMAIN_WEIGHTS["ai"],
                        round(result.llm_result.security_score * DOMAIN_WEIGHTS["ai"], 1),
                        result.llm_result.failed,
                        sum(1 for f in result.llm_result.findings
                            if f.severity == "critical" and f.result == "fail")),
        ]

        result.domain_scores = scores
        result.overall_score = round(sum(s.weighted_score for s in scores), 1)
        result.overall_grade = (
            "A" if result.overall_score >= 90 else
            "B" if result.overall_score >= 80 else
            "C" if result.overall_score >= 70 else
            "D" if result.overall_score >= 60 else "F"
        )

        return result
