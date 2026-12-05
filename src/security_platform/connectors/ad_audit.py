"""Connector for ad-security-auditor."""

from dataclasses import dataclass, field


@dataclass
class ADFinding:
    finding_id: str
    title: str
    category: str
    severity: str  # critical, high, medium, low
    description: str
    remediation: str
    cis_ref: str
    attack_id: str


@dataclass
class ADResult:
    findings: list[ADFinding] = field(default_factory=list)
    score: float = 0.0
    grade: str = "F"
    total_checks: int = 0
    passed: int = 0
    failed: int = 0


class ADConnector:
    """Interface to ad-security-auditor."""

    def run_demo(self) -> ADResult:
        findings = [
            ADFinding("AD-001", "Kerberoastable service accounts found", "kerberos", "critical",
                      "3 service accounts with SPNs are vulnerable to Kerberoasting",
                      "Use group Managed Service Accounts (gMSA) or rotate passwords to 25+ characters",
                      "CIS 2.1.3", "T1558.003"),
            ADFinding("AD-002", "Unconstrained delegation on 2 servers", "delegation", "critical",
                      "SRV-APP01 and SRV-FILE02 have unconstrained delegation enabled",
                      "Switch to constrained delegation or resource-based constrained delegation",
                      "CIS 2.3.1", "T1558.001"),
            ADFinding("AD-003", "15 stale accounts (90+ days inactive)", "stale", "high",
                      "15 user accounts have not logged in for over 90 days",
                      "Disable or remove stale accounts, implement automated lifecycle management",
                      "CIS 1.1.4", "T1078.002"),
            ADFinding("AD-004", "Password policy below minimum length", "passwords", "high",
                      "Domain password policy requires only 8 characters minimum",
                      "Increase minimum password length to 14+ characters",
                      "CIS 1.1.1", "T1110.001"),
            ADFinding("AD-005", "5 shadow admin accounts detected", "privileges", "high",
                      "5 accounts have indirect admin access through nested group membership",
                      "Flatten admin group nesting, audit effective permissions",
                      "CIS 2.2.1", "T1078.002"),
            ADFinding("AD-006", "GenericAll ACL on Domain Admins OU", "acl", "critical",
                      "Non-admin group has GenericAll permission on the Domain Admins OU",
                      "Remove overly permissive ACLs, follow least-privilege model",
                      "CIS 2.4.2", "T1222.001"),
            ADFinding("AD-007", "ESC1 vulnerable certificate template", "certificates", "critical",
                      "WebServer template allows low-privilege users to request certs with SANs",
                      "Restrict enrollment permissions, require manager approval, disable SAN",
                      "N/A", "T1649"),
            ADFinding("AD-008", "LDAP signing not enforced", "passwords", "medium",
                      "Domain controller does not require LDAP signing",
                      "Enable LDAP signing via Group Policy",
                      "CIS 2.3.6", "T1557.001"),
        ]

        total_checks = 52
        failed = len(findings)
        passed = total_checks - failed
        score = round(passed / total_checks * 100, 1)
        grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

        return ADResult(
            findings=findings,
            score=score,
            grade=grade,
            total_checks=total_checks,
            passed=passed,
            failed=failed,
        )
