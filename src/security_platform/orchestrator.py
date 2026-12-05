"""Workflow execution engine."""

from security_platform.config import WORKFLOW_REGISTRY
from security_platform.workflows.attack_to_detect import AttackToDetectWorkflow
from security_platform.workflows.hunt_from_gaps import HuntFromGapsWorkflow
from security_platform.workflows.full_assessment import FullAssessmentWorkflow
from security_platform.workflows.incident_pipeline import IncidentPipelineWorkflow
from security_platform.workflows.posture_dashboard import PostureDashboardWorkflow


WORKFLOW_CLASSES = {
    "attack-to-detect": AttackToDetectWorkflow,
    "hunt-from-gaps": HuntFromGapsWorkflow,
    "full-assessment": FullAssessmentWorkflow,
    "incident-pipeline": IncidentPipelineWorkflow,
    "posture-dashboard": PostureDashboardWorkflow,
}


def list_workflows() -> dict[str, str]:
    return WORKFLOW_REGISTRY


def run_workflow(name: str, demo: bool = True):
    if name not in WORKFLOW_CLASSES:
        raise ValueError(f"Unknown workflow: {name}. Available: {', '.join(WORKFLOW_CLASSES)}")

    workflow = WORKFLOW_CLASSES[name]()
    return workflow.run(demo=demo)
