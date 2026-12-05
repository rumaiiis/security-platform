"""Workflow definitions for the security platform."""

from security_platform.workflows.attack_to_detect import AttackToDetectWorkflow
from security_platform.workflows.hunt_from_gaps import HuntFromGapsWorkflow
from security_platform.workflows.full_assessment import FullAssessmentWorkflow
from security_platform.workflows.incident_pipeline import IncidentPipelineWorkflow
from security_platform.workflows.posture_dashboard import PostureDashboardWorkflow

__all__ = [
    "AttackToDetectWorkflow",
    "HuntFromGapsWorkflow",
    "FullAssessmentWorkflow",
    "IncidentPipelineWorkflow",
    "PostureDashboardWorkflow",
]
