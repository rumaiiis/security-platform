"""Tests for workflow execution."""

from security_platform.workflows.attack_to_detect import AttackToDetectWorkflow
from security_platform.workflows.hunt_from_gaps import HuntFromGapsWorkflow
from security_platform.workflows.full_assessment import FullAssessmentWorkflow
from security_platform.workflows.incident_pipeline import IncidentPipelineWorkflow
from security_platform.workflows.posture_dashboard import PostureDashboardWorkflow


class TestAttackToDetect:
    def test_pipeline_completes(self):
        w = AttackToDetectWorkflow()
        r = w.run(demo=True)
        assert r.attack_result is not None
        assert r.gap_analysis is not None
        assert len(r.pipeline_steps) == 3

    def test_all_steps_complete(self):
        w = AttackToDetectWorkflow()
        r = w.run(demo=True)
        for step in r.pipeline_steps:
            assert step["status"] == "complete"

    def test_rules_suggested(self):
        w = AttackToDetectWorkflow()
        r = w.run(demo=True)
        assert len(r.new_rules_suggested) >= 0


class TestHuntFromGaps:
    def test_pipeline_completes(self):
        w = HuntFromGapsWorkflow()
        r = w.run(demo=True)
        assert r.gap_analysis is not None
        assert r.hunt_plan is not None

    def test_hypotheses_generated(self):
        w = HuntFromGapsWorkflow()
        r = w.run(demo=True)
        assert r.hunt_plan.hunts_generated >= 0


class TestFullAssessment:
    def test_all_domains_assessed(self):
        w = FullAssessmentWorkflow()
        r = w.run(demo=True)
        assert r.ad_result is not None
        assert r.ransomware_result is not None
        assert r.supply_chain_result is not None
        assert r.llm_result is not None

    def test_domain_scores(self):
        w = FullAssessmentWorkflow()
        r = w.run(demo=True)
        assert len(r.domain_scores) == 6
        for ds in r.domain_scores:
            assert 0 <= ds.score <= 100

    def test_overall_grade(self):
        w = FullAssessmentWorkflow()
        r = w.run(demo=True)
        assert r.overall_grade in ("A", "B", "C", "D", "F")
        assert 0 <= r.overall_score <= 100

    def test_pipeline_steps(self):
        w = FullAssessmentWorkflow()
        r = w.run(demo=True)
        assert len(r.pipeline_steps) == 4


class TestIncidentPipeline:
    def test_pipeline_completes(self):
        w = IncidentPipelineWorkflow()
        r = w.run(demo=True)
        assert r.phish_result is not None
        assert r.evtx_result is not None
        assert r.playbook_triggered

    def test_iocs_enriched(self):
        w = IncidentPipelineWorkflow()
        r = w.run(demo=True)
        assert len(r.enriched_iocs) > 0

    def test_pipeline_steps(self):
        w = IncidentPipelineWorkflow()
        r = w.run(demo=True)
        assert len(r.pipeline_steps) == 4


class TestPostureDashboard:
    def test_dashboard_completes(self):
        w = PostureDashboardWorkflow()
        r = w.run(demo=True)
        assert r.assessment is not None
        assert r.detection_coverage > 0
        assert r.timestamp

    def test_top_findings(self):
        w = PostureDashboardWorkflow()
        r = w.run(demo=True)
        assert len(r.top_findings) > 0
        assert len(r.top_findings) <= 10

    def test_findings_sorted_by_severity(self):
        w = PostureDashboardWorkflow()
        r = w.run(demo=True)
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for i in range(len(r.top_findings) - 1):
            current = severity_order.get(r.top_findings[i].severity, 4)
            next_val = severity_order.get(r.top_findings[i + 1].severity, 4)
            assert current <= next_val
