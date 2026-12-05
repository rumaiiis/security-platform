"""Connector for threat-hunting-workbench."""

from dataclasses import dataclass, field


@dataclass
class HuntHypothesis:
    hypothesis_id: str
    title: str
    technique_id: str
    tactic: str
    description: str
    kql_query: str
    spl_query: str
    priority: str  # critical, high, medium, low


@dataclass
class HuntPlan:
    hypotheses: list[HuntHypothesis] = field(default_factory=list)
    total_gaps: int = 0
    hunts_generated: int = 0


class ThreatHuntingConnector:
    """Interface to threat-hunting-workbench."""

    def run_demo(self, gaps: list[str] | None = None) -> HuntPlan:
        gap_list = gaps or ["T1041", "T1105", "T1005", "T1087.001"]

        templates = {
            "T1041": HuntHypothesis(
                "HUNT-001", "C2 exfiltration over standard protocols", "T1041", "exfiltration",
                "Hunt for data exfiltration patterns over HTTP/HTTPS that bypass DLP",
                'SecurityEvent\n| where EventID == 5156\n| where DestinationPort in (80, 443)\n| summarize TotalBytes=sum(SentBytes) by SourceAddress, DestinationAddress, bin(TimeGenerated, 1h)\n| where TotalBytes > 100000000',
                'index=firewall sourcetype=traffic dest_port IN (80, 443)\n| stats sum(bytes_out) as total_bytes by src_ip dest_ip span=1h\n| where total_bytes > 100000000',
                "high",
            ),
            "T1105": HuntHypothesis(
                "HUNT-002", "Ingress tool transfer via certutil or bitsadmin", "T1105", "command-and-control",
                "Hunt for file downloads using living-off-the-land binaries",
                'DeviceProcessEvents\n| where FileName in~ ("certutil.exe", "bitsadmin.exe")\n| where ProcessCommandLine has_any ("urlcache", "transfer", "download")\n| project Timestamp, DeviceName, ProcessCommandLine',
                'index=sysmon EventCode=1 (Image="*certutil.exe" OR Image="*bitsadmin.exe")\n| search CommandLine="*urlcache*" OR CommandLine="*transfer*"',
                "high",
            ),
            "T1005": HuntHypothesis(
                "HUNT-003", "Bulk local data collection before exfil", "T1005", "collection",
                "Hunt for rapid file access patterns suggesting staging for exfiltration",
                'DeviceFileEvents\n| where ActionType == "FileRead"\n| summarize FileCount=count(), UniqueFiles=dcount(FileName) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 5m)\n| where FileCount > 100',
                'index=sysmon EventCode=11\n| stats count as file_count dc(TargetFilename) as unique_files by Computer Image span=5m\n| where file_count > 100',
                "medium",
            ),
            "T1087.001": HuntHypothesis(
                "HUNT-004", "Rapid local account enumeration", "T1087.001", "discovery",
                "Hunt for automated account enumeration indicating recon activity",
                'SecurityEvent\n| where EventID in (4798, 4799)\n| summarize EnumCount=count() by SubjectUserName, Computer, bin(TimeGenerated, 5m)\n| where EnumCount > 10',
                'index=wineventlog EventCode IN (4798, 4799)\n| stats count by SubjectUserName Computer span=5m\n| where count > 10',
                "medium",
            ),
            "T1059.004": HuntHypothesis(
                "HUNT-005", "Suspicious bash reverse shell patterns", "T1059.004", "execution",
                "Hunt for bash one-liner reverse shell patterns on Linux hosts",
                'Syslog\n| where ProcessName == "bash"\n| where SyslogMessage has_any ("/dev/tcp", "mkfifo", "nc -e", "ncat")\n| project TimeGenerated, Computer, SyslogMessage',
                'index=linux sourcetype=syslog process=bash\n| search "/dev/tcp" OR "mkfifo" OR "nc -e"',
                "critical",
            ),
            "T1548.001": HuntHypothesis(
                "HUNT-006", "SUID binary abuse on Linux", "T1548.001", "privilege-escalation",
                "Hunt for execution of uncommon SUID binaries that could indicate privilege escalation",
                'Syslog\n| where Facility == "authpriv"\n| where SyslogMessage has "setuid"\n| where SyslogMessage !has_any ("sudo", "su", "passwd")',
                'index=linux sourcetype=secure\n| search "setuid" NOT (process=sudo OR process=su OR process=passwd)',
                "high",
            ),
        }

        hypotheses = []
        for gap in gap_list:
            if gap in templates:
                hypotheses.append(templates[gap])
            else:
                hypotheses.append(HuntHypothesis(
                    f"HUNT-{len(hypotheses)+10:03d}",
                    f"Hunt for {gap} activity",
                    gap, "unknown",
                    f"Generated hypothesis for uncovered technique {gap}",
                    f"// KQL query template for {gap}\nSecurityEvent\n| where EventID != 0\n| take 100",
                    f"// SPL query template for {gap}\nindex=* | head 100",
                    "medium",
                ))

        return HuntPlan(
            hypotheses=hypotheses,
            total_gaps=len(gap_list),
            hunts_generated=len(hypotheses),
        )
