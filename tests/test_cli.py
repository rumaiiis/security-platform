"""Tests for CLI interface."""

import tempfile
import os
from security_platform.cli import main


class TestCLI:
    def test_list_command(self):
        assert main(["list"]) == 0

    def test_run_workflow(self):
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            path = f.name
        try:
            assert main(["run", "attack-to-detect", "--demo", "-o", path]) == 0
            assert os.path.exists(path)
        finally:
            os.unlink(path)

    def test_dashboard_command(self):
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            path = f.name
        try:
            assert main(["dashboard", "--demo", "-o", path]) == 0
            assert os.path.exists(path)
        finally:
            os.unlink(path)

    def test_invalid_workflow(self):
        assert main(["run", "nonexistent"]) == 1

    def test_no_command(self):
        assert main([]) == 0
