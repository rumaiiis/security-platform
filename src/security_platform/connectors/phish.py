"""Connector for phish-analyzer."""

from dataclasses import dataclass, field


@dataclass
class PhishIOC:
    ioc_type: str  # url, domain, ip, email, hash
    value: str
    context: str


@dataclass
class PhishResult:
    risk_score: int = 0
    verdict: str = ""
    spf_pass: bool = False
    dkim_pass: bool = False
    dmarc_pass: bool = False
    urls_found: int = 0
    attachments_found: int = 0
    iocs: list[PhishIOC] = field(default_factory=list)


class PhishConnector:
    """Interface to phish-analyzer."""

    def run_demo(self) -> PhishResult:
        return PhishResult(
            risk_score=85,
            verdict="Likely phishing",
            spf_pass=False,
            dkim_pass=False,
            dmarc_pass=False,
            urls_found=3,
            attachments_found=1,
            iocs=[
                PhishIOC("url", "hxxps://login-verify.example.test/auth", "Credential harvesting page"),
                PhishIOC("domain", "login-verify.example.test", "Lookalike domain registered 2 days ago"),
                PhishIOC("ip", "198.51.100.44", "Hosting IP for phishing domain"),
                PhishIOC("email", "noreply@login-verify.example.test", "Sender address"),
                PhishIOC("hash", "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "Attachment MD5"),
            ],
        )
