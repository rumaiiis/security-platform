"""Connector for evtx-triage."""

from dataclasses import dataclass, field


@dataclass
class EVTXDetection:
    detection_name: str
    event_id: int
    timestamp: str
    severity: str
    source: str
    details: str


@dataclass
class EVTXResult:
    events_parsed: int = 0
    detections: list[EVTXDetection] = field(default_factory=list)
    timeline_entries: int = 0
    iocs_found: list[str] = field(default_factory=list)


class EVTXConnector:
    """Interface to evtx-triage."""

    def run_demo(self, iocs: list[str] | None = None) -> EVTXResult:
        detections = [
            EVTXDetection("Encoded PowerShell execution", 4104, "2026-12-05T14:23:11Z",
                          "high", "Security.evtx",
                          "Base64-encoded PowerShell command detected in ScriptBlock logging"),
            EVTXDetection("LSASS process access", 10, "2026-12-05T14:25:33Z",
                          "critical", "Sysmon.evtx",
                          "Process accessed lsass.exe memory (GrantedAccess: 0x1010)"),
            EVTXDetection("New scheduled task created", 4698, "2026-12-05T14:28:17Z",
                          "medium", "Security.evtx",
                          "Scheduled task 'WindowsUpdate' created by non-admin user"),
            EVTXDetection("Event log cleared", 1102, "2026-12-05T14:35:44Z",
                          "high", "Security.evtx",
                          "Security event log was cleared by SYSTEM"),
        ]

        ioc_matches = []
        if iocs:
            for ioc in iocs[:3]:
                ioc_matches.append(ioc)

        return EVTXResult(
            events_parsed=14523,
            detections=detections,
            timeline_entries=847,
            iocs_found=ioc_matches,
        )
