# Security Platform

[![CI](https://github.com/rumaiiis/security-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/security-platform/actions/workflows/ci.yml)
[![CodeQL](https://github.com/rumaiiis/security-platform/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/security-platform/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![Docker](https://img.shields.io/badge/docker-ready-blue?style=flat-square)](https://hub.docker.com/r/rumaiiis/security-platform)

Orchestration layer that chains 27 defensive security tools into automated end-to-end workflows. Run attack simulations, detect coverage gaps, generate threat hunts, assess security posture, and respond to incidents -- all from a single CLI.

## Why this exists

Individual security tools solve individual problems. But real security operations chain tools together: an attack simulation feeds a gap analysis, which generates threat hunt hypotheses, which produce new detection rules. This platform wires those pipelines together so you can run them with one command.

## Workflows

### 1. Attack-to-Detect Pipeline

Run attack techniques, find detection gaps, generate rules for uncovered techniques.

```
attack-simulation-framework (execute ATT&CK techniques)
  -> detection-as-code (gap analysis against rule library)
    -> sigma-rule-generator (create rules for uncovered techniques)
      -> detection-as-code (validate new rules)
```

### 2. Hunt-from-Gaps

Turn detection gaps into structured threat hunts with KQL and SPL queries.

```
detection-as-code (find uncovered ATT&CK techniques)
  -> threat-hunting-workbench (generate hypotheses per gap)
    -> KQL/SPL queries ready to run in Sentinel or Splunk
```

### 3. Full Security Assessment

Combined posture check across identity, ransomware readiness, supply chain, and AI security.

```
ad-security-auditor (Active Directory health)
  + ransomware-readiness-assessor (ransomware posture)
    + supply-chain-analyzer (dependency risk)
      + llm-security-scanner (AI application risk)
        -> unified risk dashboard with domain scores
```

### 4. Incident Pipeline

End-to-end phishing incident response from email analysis to containment.

```
phish-analyzer (analyze suspicious email)
  -> threat-intel-aggregator (enrich extracted IOCs)
    -> evtx-triage (search for IOCs in event logs)
      -> ir-playbook-runner (trigger response playbook)
```

### 5. Posture Dashboard

Aggregate results from all tools into one executive dashboard with overall score, domain breakdown, and prioritized findings.

## Architecture

```
security-platform/
  src/security_platform/
    cli.py                 CLI entry point
    orchestrator.py        Workflow execution engine
    config.py              Workflow configuration
    reporter.py            Unified HTML report generator (inline SVG charts)
    demo.py                Demo mode runner
    workflows/
      attack_to_detect.py  Attack sim -> gap analysis -> rule generation
      hunt_from_gaps.py    Detection gaps -> threat hunt hypotheses
      full_assessment.py   AD + ransomware + supply chain + AI assessment
      incident_pipeline.py Phishing -> IOC enrichment -> log search -> response
      posture_dashboard.py Unified posture dashboard from all tools
    connectors/
      attack_sim.py        attack-simulation-framework interface
      detection.py         detection-as-code interface
      threat_hunting.py    threat-hunting-workbench interface
      ad_audit.py          ad-security-auditor interface
      ransomware.py        ransomware-readiness-assessor interface
      supply_chain.py      supply-chain-analyzer interface
      llm_scanner.py       llm-security-scanner interface
      phish.py             phish-analyzer interface
      evtx.py              evtx-triage interface
```

## Quick start

```bash
git clone https://github.com/rumaiiis/security-platform.git
cd security-platform
pip install -e .
```

## Usage

```bash
# List available workflows
security-platform list

# Run the posture dashboard (demo mode)
security-platform dashboard --demo -o dashboard.html

# Run attack-to-detect pipeline
security-platform run attack-to-detect --demo -o pipeline_report.html

# Run full security assessment
security-platform run full-assessment --demo -o assessment_report.html

# Run incident response pipeline
security-platform run incident-pipeline --demo -o incident_report.html

# Run hunt-from-gaps
security-platform run hunt-from-gaps --demo -o hunt_report.html
```

## Sample output

```
$ security-platform dashboard --demo -o dashboard.html

[*] Generating unified security posture dashboard...
  [OK] AD Security Audit: Grade: B (84.6%)
  [OK] Ransomware Readiness: Moderate (68.3%)
  [OK] Supply Chain Analysis: 6 findings
  [OK] LLM Security Scan: Score: 40.0%
  [OK] Full Assessment: Overall: D (60.4%)
  [OK] Detection Coverage: 68.0% coverage
  [OK] Finding Aggregation: 10 priority findings

[+] Dashboard saved to: dashboard.html
```

```
$ security-platform run attack-to-detect --demo -o report.html

[*] Running workflow: attack-to-detect
  [OK] Attack Simulation: 25 techniques, 68.0% detected
  [OK] Gap Analysis: 3 uncovered techniques
  [OK] Rule Generation: 3 rules suggested

[+] Report saved to: report.html
```

## Connected tools

This platform integrates with these repositories:

| Domain | Tool | Purpose |
|--------|------|---------|
| Attack Sim | [attack-simulation-framework](https://github.com/rumaiiis/attack-simulation-framework) | ATT&CK technique execution (191 techniques) |
| Detection | [detection-as-code](https://github.com/rumaiiis/detection-as-code) | Sigma rule CI/CD pipeline |
| Detection | [sigma-rule-generator](https://github.com/rumaiiis/sigma-rule-generator) | Auto-generate detection rules |
| Detection | [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) | ATT&CK coverage mapping |
| Hunting | [threat-hunting-workbench](https://github.com/rumaiiis/threat-hunting-workbench) | Hypothesis tracking and query generation |
| Identity | [ad-security-auditor](https://github.com/rumaiiis/ad-security-auditor) | Active Directory security audit |
| Identity | [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) | Entra ID security audit |
| Identity | [attack-path-mapper](https://github.com/rumaiiis/attack-path-mapper) | Identity attack path analysis |
| Readiness | [ransomware-readiness-assessor](https://github.com/rumaiiis/ransomware-readiness-assessor) | Ransomware readiness assessment |
| Supply Chain | [supply-chain-analyzer](https://github.com/rumaiiis/supply-chain-analyzer) | Dependency security scanning |
| AI Security | [llm-security-scanner](https://github.com/rumaiiis/llm-security-scanner) | LLM application security testing |
| AI Security | [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) | Offensive AI agent detections |
| Email | [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) | Phishing email triage |
| DFIR | [evtx-triage](https://github.com/rumaiiis/evtx-triage) | Windows event log analysis |
| Response | [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) | Automated incident response |
| Threat Intel | [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) | IOC aggregation and enrichment |
| Malware | [yara-forge](https://github.com/rumaiiis/yara-forge) | YARA rule development |
| Malware | [malware-config-extractor](https://github.com/rumaiiis/malware-config-extractor) | Malware config extraction |
| Network | [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) | PCAP analysis and beaconing detection |
| Deception | [honeypot-logger](https://github.com/rumaiiis/honeypot-logger) | SSH/HTTP/SMB honeypot |
| Cloud | [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) | AWS security audit |
| Container | [container-security-scanner](https://github.com/rumaiiis/container-security-scanner) | Dockerfile and K8s scanning |
| SOC | [soc-metrics-tracker](https://github.com/rumaiiis/soc-metrics-tracker) | SOC performance dashboard |
| SIEM | [log-source-monitor](https://github.com/rumaiiis/log-source-monitor) | Log source health monitoring |
| Lab | [sentinel-defender-lab](https://github.com/rumaiiis/sentinel-defender-lab) | Sentinel detection lab |
| Demo | [security-toolkit-demo](https://github.com/rumaiiis/security-toolkit-demo) | Integration demonstrations |

## Docker

```bash
docker build -t security-platform .
docker run --rm -v $(pwd)/output:/app/output security-platform
```

## Tests

```bash
# Run full test suite
make test

# Run with coverage
python3 -m pytest tests/ -v --cov=security_platform --cov-report=term-missing
```

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
