"""
Base module class for all hunting phases.
"""

from abc import ABC, abstractmethod
from rich.console import Console

from ..core.tool_runner import ToolRunner
from ..core.orchestrator import HuntContext
from ..llm.manager import LLMManager

console = Console()


class BaseModule(ABC):
    """Base class for all hunting modules."""

    name: str = "base"

    def log(self, msg: str, style: str = ""):
        prefix = f"[bold cyan][{self.name.upper()}][/]"
        if style:
            console.print(f"{prefix} [{style}]{msg}[/]")
        else:
            console.print(f"{prefix} {msg}")

    def log_found(self, count: int, item: str):
        self.log(f"Found [bold green]{count}[/] {item}")

    def log_tool(self, tool: str, status: str = "running"):
        icons = {"running": "⟳", "done": "✓", "skip": "⊘", "fail": "✗"}
        icon = icons.get(status, "•")
        colors = {"running": "yellow", "done": "green", "skip": "dim", "fail": "red"}
        color = colors.get(status, "white")
        self.log(f"[{color}]{icon} {tool}[/]")

    @abstractmethod
    async def execute(self, ctx: HuntContext, runner: ToolRunner, llm: LLMManager) -> HuntContext:
        pass
