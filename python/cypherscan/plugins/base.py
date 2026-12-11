from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..models import Artifact, Finding, NewArtifact, SolveContext


@dataclass
class PluginOutput:
    artifacts: list[NewArtifact] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: str | None = None


class BasePlugin(ABC):
    name: str = "base"

    @abstractmethod
    def can_handle(self, artifact: Artifact) -> bool:
        """Return True if this plugin should inspect the artifact."""

    @abstractmethod
    def run(self, artifact: Artifact, ctx: SolveContext) -> PluginOutput:
        """Inspect or transform an artifact and return new artifacts/findings."""
