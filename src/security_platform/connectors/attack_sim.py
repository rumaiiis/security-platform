"""Connector for attack-simulation-framework."""

from dataclasses import dataclass, field
import random


@dataclass
class TechniqueResult:
    technique_id: str
    name: str
    tactic: str
    platform: str
    outcome: str  # blocked, alerted, not_detected
    risk_level: str  # High, Medium, Low


@dataclass
class AttackSimResult:
    techniques: list[TechniqueResult] = field(default_factory=list)
    total: int = 0
    blocked: int = 0
    alerted: int = 0
    not_detected: int = 0
    detection_rate: float = 0.0
    gaps: list[str] = field(default_factory=list)


class AttackSimConnector:
    """Interface to attack-simulation-framework."""

    def run_demo(self) -> AttackSimResult:
        techniques = [
            ("T1566.001", "Phishing Attachment", "initial-access", "windows"),
            ("T1059.001", "PowerShell", "execution", "windows"),
            ("T1547.001", "Registry Run Keys", "persistence", "windows"),
            ("T1055.001", "DLL Injection", "privilege-escalation", "windows"),
            ("T1562.001", "Disable Security Tools", "defense-evasion", "windows"),
            ("T1003.001", "LSASS Memory Dump", "credential-access", "windows"),
            ("T1082", "System Info Discovery", "discovery", "windows"),
            ("T1021.002", "SMB Admin Shares", "lateral-movement", "windows"),
            ("T1005", "Data from Local System", "collection", "windows"),
            ("T1105", "Ingress Tool Transfer", "command-and-control", "windows"),
            ("T1041", "Exfiltration Over C2", "exfiltration", "windows"),
            ("T1486", "Data Encrypted for Impact", "impact", "windows"),
            ("T1087.001", "Local Account Discovery", "discovery", "windows"),
            ("T1053.005", "Scheduled Task", "persistence", "windows"),
            ("T1548.002", "UAC Bypass", "privilege-escalation", "windows"),
            ("T1070.001", "Clear Windows Event Logs", "defense-evasion", "windows"),
            ("T1552.001", "Credentials in Files", "credential-access", "windows"),
            ("T1016", "System Network Config", "discovery", "windows"),
            ("T1021.001", "RDP", "lateral-movement", "windows"),
            ("T1560.001", "Archive via Utility", "collection", "windows"),
            ("T1059.004", "Bash", "execution", "linux"),
            ("T1053.003", "Cron", "persistence", "linux"),
            ("T1548.001", "SUID/SGID Abuse", "privilege-escalation", "linux"),
            ("T1552.004", "SSH Keys", "credential-access", "linux"),
            ("T1070.002", "Clear Linux Logs", "defense-evasion", "linux"),
        ]

        outcomes = ["blocked", "alerted", "not_detected"]
        weights = [0.30, 0.40, 0.30]
        random.seed(42)

        results = []
        for tid, name, tactic, platform in techniques:
            outcome = random.choices(outcomes, weights=weights, k=1)[0]
            risk = "High" if tactic in ("credential-access", "lateral-movement", "impact") else (
                "Medium" if tactic in ("execution", "persistence", "privilege-escalation") else "Low"
            )
            results.append(TechniqueResult(tid, name, tactic, platform, outcome, risk))

        blocked = sum(1 for r in results if r.outcome == "blocked")
        alerted = sum(1 for r in results if r.outcome == "alerted")
        not_detected = sum(1 for r in results if r.outcome == "not_detected")
        gaps = [r.technique_id for r in results if r.outcome == "not_detected"]

        return AttackSimResult(
            techniques=results,
            total=len(results),
            blocked=blocked,
            alerted=alerted,
            not_detected=not_detected,
            detection_rate=round((blocked + alerted) / len(results) * 100, 1),
            gaps=gaps,
        )
