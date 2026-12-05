"""Demo mode runner for all workflows."""

from security_platform.orchestrator import run_workflow, list_workflows
from security_platform.reporter import generate_posture_report, generate_workflow_report


def run_demo(workflow_name: str, output: str = "report.html") -> str:
    result = run_workflow(workflow_name, demo=True)

    if workflow_name == "posture-dashboard":
        return generate_posture_report(result, output)
    else:
        return generate_workflow_report(result, workflow_name, output)


def run_all_demos(output_dir: str = ".") -> list[str]:
    outputs = []
    for name in list_workflows():
        output = f"{output_dir}/{name}_report.html"
        run_demo(name, output)
        outputs.append(output)
    return outputs
