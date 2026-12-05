"""Workflow configuration and defaults."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class ToolConfig:
    """Configuration for a single tool connector."""

    enabled: bool = True
    path: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class WorkflowConfig:
    """Configuration for a workflow run."""

    name: str = ""
    demo: bool = True
    output: str = "report.html"
    tools: dict[str, ToolConfig] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_yaml(cls, path: str) -> "WorkflowConfig":
        data = yaml.safe_load(Path(path).read_text())
        tools = {}
        for name, cfg in data.get("tools", {}).items():
            tools[name] = ToolConfig(**cfg) if isinstance(cfg, dict) else ToolConfig(enabled=cfg)
        return cls(
            name=data.get("name", ""),
            demo=data.get("demo", True),
            output=data.get("output", "report.html"),
            tools=tools,
            params=data.get("params", {}),
        )


DOMAIN_WEIGHTS = {
    "identity": 0.20,
    "network": 0.15,
    "endpoint": 0.20,
    "cloud": 0.15,
    "supply_chain": 0.15,
    "ai": 0.15,
}

WORKFLOW_REGISTRY: dict[str, str] = {
    "attack-to-detect": "Attack simulation to detection gap closure pipeline",
    "hunt-from-gaps": "Detection gap to threat hunt hypothesis generator",
    "full-assessment": "Combined AD, ransomware, supply chain, and AI security assessment",
    "incident-pipeline": "Phishing analysis through incident response pipeline",
    "posture-dashboard": "Unified security posture dashboard from all tools",
}
