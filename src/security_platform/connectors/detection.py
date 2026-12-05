"""Connector for detection-as-code."""

from dataclasses import dataclass, field


@dataclass
class DetectionRule:
    rule_id: str
    title: str
    technique_id: str
    tactic: str
    severity: str
    status: str  # active, testing, deprecated


@dataclass
class GapAnalysis:
    total_techniques: int = 0
    covered: int = 0
    partial: int = 0
    uncovered: int = 0
    coverage_pct: float = 0.0
    gaps: list[str] = field(default_factory=list)
    rules: list[DetectionRule] = field(default_factory=list)


class DetectionConnector:
    """Interface to detection-as-code."""

    def run_demo(self, attack_gaps: list[str] | None = None) -> GapAnalysis:
        rules = [
            DetectionRule("DaC-001", "PowerShell Encoded Command", "T1059.001", "execution", "high", "active"),
            DetectionRule("DaC-002", "Registry Run Key Modification", "T1547.001", "persistence", "medium", "active"),
            DetectionRule("DaC-003", "LSASS Access", "T1003.001", "credential-access", "critical", "active"),
            DetectionRule("DaC-004", "Scheduled Task Creation", "T1053.005", "persistence", "medium", "active"),
            DetectionRule("DaC-005", "UAC Bypass via Fodhelper", "T1548.002", "privilege-escalation", "high", "active"),
            DetectionRule("DaC-006", "SMB Lateral Movement", "T1021.002", "lateral-movement", "high", "active"),
            DetectionRule("DaC-007", "Event Log Clearing", "T1070.001", "defense-evasion", "high", "active"),
            DetectionRule("DaC-008", "RDP Brute Force", "T1021.001", "lateral-movement", "medium", "active"),
            DetectionRule("DaC-009", "Credential in Files Search", "T1552.001", "credential-access", "medium", "testing"),
            DetectionRule("DaC-010", "Archive Creation", "T1560.001", "collection", "low", "active"),
            DetectionRule("DaC-011", "DLL Injection via CreateRemoteThread", "T1055.001", "privilege-escalation", "critical", "active"),
            DetectionRule("DaC-012", "Phishing Attachment Execution", "T1566.001", "initial-access", "high", "active"),
            DetectionRule("DaC-013", "System Info Discovery Commands", "T1082", "discovery", "low", "active"),
            DetectionRule("DaC-014", "Network Config Discovery", "T1016", "discovery", "low", "testing"),
            DetectionRule("DaC-015", "Data Encryption Ransomware", "T1486", "impact", "critical", "active"),
        ]

        covered_ids = {r.technique_id for r in rules if r.status == "active"}
        partial_ids = {r.technique_id for r in rules if r.status == "testing"}

        all_techniques = set(attack_gaps or []) | covered_ids | partial_ids
        total = len(all_techniques)
        covered = len(covered_ids)
        partial = len(partial_ids - covered_ids)
        uncovered = total - covered - partial
        gaps = sorted(all_techniques - covered_ids - partial_ids)

        return GapAnalysis(
            total_techniques=total,
            covered=covered,
            partial=partial,
            uncovered=uncovered,
            coverage_pct=round(covered / max(total, 1) * 100, 1),
            gaps=gaps,
            rules=rules,
        )
