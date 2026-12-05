"""CLI entry point for the security platform."""

import argparse
import sys

from security_platform import __version__
from security_platform.orchestrator import list_workflows, run_workflow
from security_platform.reporter import generate_posture_report, generate_workflow_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="security-platform",
        description="Security platform orchestrating defensive tools into automated workflows",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    # list command
    sub.add_parser("list", help="List available workflows")

    # run command
    run_parser = sub.add_parser("run", help="Run a workflow")
    run_parser.add_argument("workflow", help="Workflow name")
    run_parser.add_argument("--demo", action="store_true", default=True, help="Run in demo mode (default)")
    run_parser.add_argument("-o", "--output", default="report.html", help="Output report file")
    run_parser.add_argument("--config", help="Workflow config YAML file")

    # dashboard command
    dash_parser = sub.add_parser("dashboard", help="Generate unified posture dashboard")
    dash_parser.add_argument("--demo", action="store_true", default=True, help="Run in demo mode (default)")
    dash_parser.add_argument("-o", "--output", default="dashboard.html", help="Output file")

    args = parser.parse_args(argv)

    if args.command == "list":
        print("Available workflows:\n")
        for name, desc in list_workflows().items():
            print(f"  {name:25s} {desc}")
        print(f"\nRun: security-platform run <workflow> --demo -o report.html")
        return 0

    elif args.command == "run":
        print(f"[*] Running workflow: {args.workflow}")
        try:
            result = run_workflow(args.workflow, demo=args.demo)
        except ValueError as e:
            print(f"[!] Error: {e}", file=sys.stderr)
            return 1

        if args.workflow == "posture-dashboard":
            generate_posture_report(result, args.output)
        else:
            generate_workflow_report(result, args.workflow, args.output)

        steps = getattr(result, "pipeline_steps", [])
        for step in steps:
            status = "OK" if step["status"] == "complete" else step["status"]
            detail = step.get("detail", "")
            print(f"  [{status}] {step['step']}: {detail}")

        print(f"\n[+] Report saved to: {args.output}")
        return 0

    elif args.command == "dashboard":
        print("[*] Generating unified security posture dashboard...")
        result = run_workflow("posture-dashboard", demo=args.demo)
        generate_posture_report(result, args.output)

        for step in result.pipeline_steps:
            detail = step.get("detail", "")
            print(f"  [OK] {step['step']}: {detail}")

        print(f"\n[+] Dashboard saved to: {args.output}")
        return 0

    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
