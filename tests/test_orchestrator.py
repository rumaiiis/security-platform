"""Tests for the orchestrator module."""

import pytest
from security_platform.orchestrator import list_workflows, run_workflow


class TestOrchestrator:
    def test_list_workflows(self):
        wfs = list_workflows()
        assert len(wfs) == 5
        assert "attack-to-detect" in wfs
        assert "posture-dashboard" in wfs

    def test_run_valid_workflow(self):
        result = run_workflow("attack-to-detect", demo=True)
        assert result is not None

    def test_run_invalid_workflow(self):
        with pytest.raises(ValueError, match="Unknown workflow"):
            run_workflow("nonexistent-workflow")

    def test_all_workflows_run(self):
        for name in list_workflows():
            result = run_workflow(name, demo=True)
            assert result is not None
