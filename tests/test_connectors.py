"""Tests for tool connectors."""

from security_platform.connectors.attack_sim import AttackSimConnector
from security_platform.connectors.detection import DetectionConnector
from security_platform.connectors.threat_hunting import ThreatHuntingConnector
from security_platform.connectors.ad_audit import ADConnector
from security_platform.connectors.ransomware import RansomwareConnector
from security_platform.connectors.supply_chain import SupplyChainConnector
from security_platform.connectors.llm_scanner import LLMConnector
from security_platform.connectors.phish import PhishConnector
from security_platform.connectors.evtx import EVTXConnector


class TestAttackSimConnector:
    def test_demo_returns_results(self):
        c = AttackSimConnector()
        r = c.run_demo()
        assert r.total > 0
        assert len(r.techniques) == r.total

    def test_detection_rate_range(self):
        c = AttackSimConnector()
        r = c.run_demo()
        assert 0 <= r.detection_rate <= 100

    def test_outcomes_sum(self):
        c = AttackSimConnector()
        r = c.run_demo()
        assert r.blocked + r.alerted + r.not_detected == r.total

    def test_gaps_are_not_detected(self):
        c = AttackSimConnector()
        r = c.run_demo()
        not_detected_ids = {t.technique_id for t in r.techniques if t.outcome == "not_detected"}
        assert set(r.gaps) == not_detected_ids

    def test_includes_linux_techniques(self):
        c = AttackSimConnector()
        r = c.run_demo()
        platforms = {t.platform for t in r.techniques}
        assert "linux" in platforms


class TestDetectionConnector:
    def test_demo_returns_analysis(self):
        c = DetectionConnector()
        r = c.run_demo()
        assert r.total_techniques > 0
        assert r.coverage_pct > 0

    def test_with_gaps(self):
        c = DetectionConnector()
        r = c.run_demo(["T1041", "T1105"])
        assert r.total_techniques > 0

    def test_rules_have_fields(self):
        c = DetectionConnector()
        r = c.run_demo()
        for rule in r.rules:
            assert rule.rule_id
            assert rule.technique_id
            assert rule.severity


class TestThreatHuntingConnector:
    def test_demo_generates_hypotheses(self):
        c = ThreatHuntingConnector()
        r = c.run_demo()
        assert r.hunts_generated > 0
        assert len(r.hypotheses) == r.hunts_generated

    def test_hypotheses_have_queries(self):
        c = ThreatHuntingConnector()
        r = c.run_demo(["T1041"])
        for h in r.hypotheses:
            assert h.kql_query
            assert h.spl_query

    def test_custom_gaps(self):
        c = ThreatHuntingConnector()
        r = c.run_demo(["T1041", "T1105", "T1005"])
        assert r.total_gaps == 3


class TestADConnector:
    def test_demo_returns_findings(self):
        c = ADConnector()
        r = c.run_demo()
        assert len(r.findings) > 0
        assert r.total_checks > 0

    def test_score_range(self):
        c = ADConnector()
        r = c.run_demo()
        assert 0 <= r.score <= 100

    def test_grade_valid(self):
        c = ADConnector()
        r = c.run_demo()
        assert r.grade in ("A", "B", "C", "D", "F")

    def test_findings_have_cis_ref(self):
        c = ADConnector()
        r = c.run_demo()
        for f in r.findings:
            assert f.cis_ref


class TestRansomwareConnector:
    def test_demo_returns_assessment(self):
        c = RansomwareConnector()
        r = c.run_demo()
        assert len(r.categories) == 8
        assert r.overall_score > 0

    def test_weights_sum_to_one(self):
        c = RansomwareConnector()
        r = c.run_demo()
        total_weight = sum(cat.weight for cat in r.categories)
        assert abs(total_weight - 1.0) < 0.01

    def test_maturity_level(self):
        c = RansomwareConnector()
        r = c.run_demo()
        assert r.maturity_level in ("Critical", "Low", "Moderate", "Good", "Strong")


class TestSupplyChainConnector:
    def test_demo_returns_findings(self):
        c = SupplyChainConnector()
        r = c.run_demo()
        assert len(r.findings) > 0
        assert r.total_packages > 0

    def test_risk_score_range(self):
        c = SupplyChainConnector()
        r = c.run_demo()
        assert 0 <= r.risk_score <= 100

    def test_severity_counts(self):
        c = SupplyChainConnector()
        r = c.run_demo()
        total = r.critical_count + r.high_count + r.medium_count + r.low_count
        assert total == len(r.findings)


class TestLLMConnector:
    def test_demo_returns_results(self):
        c = LLMConnector()
        r = c.run_demo()
        assert r.total_tests > 0
        assert r.passed + r.failed + r.warnings == r.total_tests

    def test_security_score_range(self):
        c = LLMConnector()
        r = c.run_demo()
        assert 0 <= r.security_score <= 100

    def test_findings_have_owasp(self):
        c = LLMConnector()
        r = c.run_demo()
        for f in r.findings:
            assert f.owasp_ref


class TestPhishConnector:
    def test_demo_returns_analysis(self):
        c = PhishConnector()
        r = c.run_demo()
        assert r.risk_score > 0
        assert len(r.iocs) > 0

    def test_verdict(self):
        c = PhishConnector()
        r = c.run_demo()
        assert r.verdict


class TestEVTXConnector:
    def test_demo_returns_detections(self):
        c = EVTXConnector()
        r = c.run_demo()
        assert r.events_parsed > 0
        assert len(r.detections) > 0

    def test_with_iocs(self):
        c = EVTXConnector()
        r = c.run_demo(["198.51.100.44", "login-verify.example.test"])
        assert len(r.iocs_found) > 0
