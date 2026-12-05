"""Tests for report generation."""

import os
import tempfile

from security_platform.orchestrator import run_workflow
from security_platform.reporter import generate_posture_report, generate_workflow_report


class TestReporter:
    def test_posture_report_generates(self):
        result = run_workflow("posture-dashboard", demo=True)
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            path = f.name
        try:
            generate_posture_report(result, path)
            assert os.path.exists(path)
            content = open(path).read()
            assert "Security Posture Dashboard" in content
            assert "<svg" in content
        finally:
            os.unlink(path)

    def test_workflow_report_generates(self):
        result = run_workflow("attack-to-detect", demo=True)
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            path = f.name
        try:
            generate_workflow_report(result, "attack-to-detect", path)
            assert os.path.exists(path)
            content = open(path).read()
            assert "Attack To Detect" in content
        finally:
            os.unlink(path)

    def test_incident_report(self):
        result = run_workflow("incident-pipeline", demo=True)
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            path = f.name
        try:
            generate_workflow_report(result, "incident-pipeline", path)
            content = open(path).read()
            assert "Phishing Analysis" in content
            assert "IOC" in content
        finally:
            os.unlink(path)

    def test_hunt_report(self):
        result = run_workflow("hunt-from-gaps", demo=True)
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            path = f.name
        try:
            generate_workflow_report(result, "hunt-from-gaps", path)
            content = open(path).read()
            assert "Hunt" in content
        finally:
            os.unlink(path)
