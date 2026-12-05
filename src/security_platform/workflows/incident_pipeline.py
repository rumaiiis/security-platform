"""Phishing analysis through incident response pipeline."""

from dataclasses import dataclass, field

from security_platform.connectors.phish import PhishConnector, PhishResult
from security_platform.connectors.evtx import EVTXConnector, EVTXResult


@dataclass
class IncidentPipelineResult:
    phish_result: PhishResult | None = None
    evtx_result: EVTXResult | None = None
    enriched_iocs: list[dict[str, str]] = field(default_factory=list)
    playbook_triggered: str = ""
    pipeline_steps: list[dict[str, str]] = field(default_factory=list)


class IncidentPipelineWorkflow:
    """Analyze phishing, extract IOCs, search logs, trigger response."""

    def __init__(self) -> None:
        self.phish = PhishConnector()
        self.evtx = EVTXConnector()

    def run(self, demo: bool = True) -> IncidentPipelineResult:
        result = IncidentPipelineResult()

        result.pipeline_steps.append({"step": "Phishing Analysis", "status": "running"})
        result.phish_result = self.phish.run_demo()
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"Risk: {result.phish_result.risk_score}/100, "
            f"{len(result.phish_result.iocs)} IOCs extracted"
        )

        result.pipeline_steps.append({"step": "IOC Enrichment", "status": "running"})
        for ioc in result.phish_result.iocs:
            enriched = {
                "type": ioc.ioc_type,
                "value": ioc.value,
                "context": ioc.context,
                "vt_score": "N/A (demo)",
                "abuseipdb_score": "N/A (demo)",
            }
            if ioc.ioc_type == "ip":
                enriched["vt_score"] = "12/90"
                enriched["abuseipdb_score"] = "87%"
            elif ioc.ioc_type == "domain":
                enriched["vt_score"] = "8/90"
                enriched["abuseipdb_score"] = "N/A"
            elif ioc.ioc_type == "hash":
                enriched["vt_score"] = "34/70"
            result.enriched_iocs.append(enriched)
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = f"{len(result.enriched_iocs)} IOCs enriched"

        result.pipeline_steps.append({"step": "Log Search (EVTX)", "status": "running"})
        ioc_values = [i.value for i in result.phish_result.iocs]
        result.evtx_result = self.evtx.run_demo(ioc_values)
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = (
            f"{result.evtx_result.events_parsed} events, "
            f"{len(result.evtx_result.detections)} detections"
        )

        result.pipeline_steps.append({"step": "Playbook Trigger", "status": "running"})
        if result.phish_result.risk_score >= 70:
            result.playbook_triggered = "phishing_response.yml"
        else:
            result.playbook_triggered = "low_risk_review.yml"
        result.pipeline_steps[-1]["status"] = "complete"
        result.pipeline_steps[-1]["detail"] = f"Triggered: {result.playbook_triggered}"

        return result
