"""Tests for configuration."""

import tempfile
import os

from security_platform.config import WorkflowConfig, DOMAIN_WEIGHTS, WORKFLOW_REGISTRY


class TestConfig:
    def test_domain_weights_sum(self):
        total = sum(DOMAIN_WEIGHTS.values())
        assert abs(total - 1.0) < 0.01

    def test_workflow_registry(self):
        assert len(WORKFLOW_REGISTRY) == 5

    def test_config_from_yaml(self):
        yaml_content = """
name: test-workflow
demo: true
output: test.html
tools:
  attack-sim:
    enabled: true
    path: /path/to/tool
params:
  key: value
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
            f.write(yaml_content)
            path = f.name
        try:
            cfg = WorkflowConfig.from_yaml(path)
            assert cfg.name == "test-workflow"
            assert cfg.demo is True
            assert "attack-sim" in cfg.tools
            assert cfg.tools["attack-sim"].enabled is True
        finally:
            os.unlink(path)

    def test_default_config(self):
        cfg = WorkflowConfig()
        assert cfg.demo is True
        assert cfg.output == "report.html"
