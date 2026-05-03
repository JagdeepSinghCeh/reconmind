"""
ReconMind — Orchestrator (The Brain)
Chains all hunting phases, uses LLM for decision-making at every junction.
"""

import asyncio
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

from ..llm.manager import LLMManager
from .tool_runner import ToolRunner

console = Console()


@dataclass
class HuntContext:
    """Shared state across all hunting phases."""
    target: str
    scope: str = "standard"
    profile: str = "default"

    # Flags
    subdomain_mode: bool = False       # --subdomain flag
    thorough_mode: bool = False        # --thorough flag

    # Collected data
    subdomains: list = field(default_factory=list)
    live_hosts: list = field(default_factory=list)
    technologies: dict = field(default_factory=dict)
    open_ports: dict = field(default_factory=dict)
    urls: list = field(default_factory=list)
    parameters: list = field(default_factory=list)
    js_files: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)

    # Findings
    vulnerabilities: list = field(default_factory=list)
    secrets: list = field(default_factory=list)
    misconfigs: list = field(default_factory=list)

    # AI insights
    ai_observations: list = field(default_factory=list)
    attack_chains: list = field(default_factory=list)

    # Metadata
    start_time: float = 0.0
    phase_timings: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    def summary(self) -> str:
        return f"""Target: {self.target}
Mode: {'Domain + Subdomains' if self.subdomain_mode else 'Domain-only'} | {'Thorough OWASP' if self.thorough_mode else 'Standard'}
Subdomains found: {len(self.subdomains)}
Live hosts: {len(self.live_hosts)}
Unique URLs: {len(self.urls)}
Parameters: {len(self.parameters)}
JS files: {len(self.js_files)}
Open ports: {sum(len(p) for p in self.open_ports.values())} across {len(self.open_ports)} hosts
Technologies: {json.dumps(dict(list(self.technologies.items())[:10]), indent=2)}
Vulnerabilities: {len(self.vulnerabilities)}
Secrets found: {len(self.secrets)}
Misconfigurations: {len(self.misconfigs)}
AI Observations: {len(self.ai_observations)}
Attack Chains identified: {len(self.attack_chains)}"""

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "scope": self.scope,
            "profile": self.profile,
            "subdomain_mode": self.subdomain_mode,
            "thorough_mode": self.thorough_mode,
            "subdomains": self.subdomains,
            "live_hosts": self.live_hosts,
            "technologies": self.technologies,
            "open_ports": self.open_ports,
            "urls": self.urls[:1000],
            "parameters": self.parameters[:500],
            "js_files": self.js_files,
            "endpoints": self.endpoints[:500],
            "vulnerabilities": self.vulnerabilities,
            "secrets": self.secrets,
            "misconfigs": self.misconfigs,
            "ai_observations": self.ai_observations,
            "attack_chains": self.attack_chains,
            "phase_timings": self.phase_timings,
            "errors": self.errors,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "HuntContext":
        ctx = cls(target=data["target"])
        for key, val in data.items():
            if hasattr(ctx, key):
                setattr(ctx, key, val)
        return ctx


class Orchestrator:
    """
    The brain of ReconMind.
    Executes phases in sequence, uses LLM to make decisions at every junction.
    """

    PHASES = ["recon", "enum", "scan", "fuzz", "analyze", "validate", "report"]

    def __init__(self, config: dict, llm: LLMManager, output_dir: Path):
        self.config = config
        self.llm = llm
        self.output_dir = output_dir
        self.tool_runner = ToolRunner(output_dir, config.get("scan", {}))
        self._modules = {}

    def register_module(self, phase: str, module):
        self._modules[phase] = module

    async def hunt(
        self,
        target: str,
        phases: Optional[list] = None,
        scope: str = "standard",
        profile: str = "default",
        resume_ctx: Optional[HuntContext] = None,
    ) -> HuntContext:
        # Read flags from config
        flags = self.config.get("_flags", {})

        ctx = resume_ctx or HuntContext(
            target=target,
            scope=scope,
            profile=profile,
            subdomain_mode=flags.get("subdomain", False),
            thorough_mode=flags.get("thorough", False),
            start_time=time.time(),
        )

        active_phases = phases or self._get_profile_phases(profile)
        active_phases = [p for p in self.PHASES if p in active_phases]

        self._print_banner(ctx, active_phases)
        self._check_tools()

        for i, phase in enumerate(active_phases):
            if phase not in self._modules:
                console.print(f"[yellow]⚠ Phase '{phase}' has no module registered, skipping[/]")
                continue

            console.print(f"\n[bold cyan]{'═' * 60}[/]")
            console.print(f"[bold cyan]  PHASE {i+1}/{len(active_phases)}: {phase.upper()}[/]")
            console.print(f"[cyan]{'═' * 60}[/]\n")

            phase_start = time.time()

            try:
                module = self._modules[phase]
                ctx = await module.execute(ctx, self.tool_runner, self.llm)
                ctx.phase_timings[phase] = round(time.time() - phase_start, 2)
                self._save_checkpoint(ctx)

                if i < len(active_phases) - 1:
                    await self._ai_decision_point(ctx, active_phases, i)

            except Exception as e:
                ctx.errors.append(f"Phase '{phase}' failed: {str(e)}")
                console.print(f"[red]✗ Phase '{phase}' failed: {e}[/]")
                ctx.phase_timings[phase] = round(time.time() - phase_start, 2)

                should_continue = await self._should_continue_after_error(ctx, phase, str(e))
                if not should_continue:
                    console.print("[red]Agent decided to stop after error.[/]")
                    break

        self._print_summary(ctx)
        return ctx

    async def _ai_decision_point(self, ctx: HuntContext, phases: list, current_idx: int):
        remaining = phases[current_idx + 1:]
        try:
            decision = await self.llm.decide_next_action(
                f"""Hunt progress so far:
{ctx.summary()}

Remaining planned phases: {remaining}

Based on what we've found so far, should we:
1. Continue with the next planned phase
2. Skip a phase (specify which and why)
3. Add additional focus to the next phase (specify what)
4. Investigate a specific interesting finding immediately

Consider: Are there any quick wins visible? Any attack chains forming?"""
            )

            if decision.get("reasoning"):
                ctx.ai_observations.append({
                    "phase": phases[current_idx],
                    "decision": decision,
                })
                if decision.get("action") != "continue":
                    console.print(
                        Panel(
                            f"[bold]Action:[/] {decision.get('action', 'continue')}\n"
                            f"[bold]Reasoning:[/] {decision.get('reasoning', 'N/A')}",
                            title="🧠 AI Decision",
                            border_style="magenta",
                        )
                    )
        except Exception as e:
            console.print(f"[dim]AI decision point skipped: {e}[/]")

    async def _should_continue_after_error(self, ctx: HuntContext, phase: str, error: str) -> bool:
        try:
            resp = await self.llm.query(
                f"Phase '{phase}' failed with error: {error}\n"
                f"Current findings: {len(ctx.vulnerabilities)} vulns, "
                f"{len(ctx.live_hosts)} hosts, {len(ctx.subdomains)} subdomains.\n"
                f"Should we continue with remaining phases? Reply with JSON: "
                f'{{"continue": true/false, "reason": "..."}}',
                json_mode=True,
            )
            data = json.loads(resp)
            return data.get("continue", True)
        except Exception:
            return True

    def _get_profile_phases(self, profile: str) -> list:
        profiles = self.config.get("profiles", {})
        if profile in profiles:
            return profiles[profile].get("phases", self.PHASES)
        return self.PHASES[:6]

    def _save_checkpoint(self, ctx: HuntContext):
        checkpoint_path = self.output_dir / "checkpoint.json"
        checkpoint_path.write_text(json.dumps(ctx.to_dict(), indent=2))

    def _check_tools(self):
        tools = self.tool_runner.check_available_tools()
        missing = self.tool_runner.get_missing_tools()

        table = Table(title="Tool Status", show_header=True, border_style="dim")
        table.add_column("Tool", style="cyan")
        table.add_column("Status", justify="center")

        for name, info in sorted(tools.items()):
            status = "[green]✓[/]" if info["installed"] else "[red]✗[/]"
            table.add_row(name, status)

        console.print(table)

        if missing:
            console.print(
                f"\n[yellow]⚠ {len(missing)} tools missing. "
                f"Agent will skip those and use alternatives where possible.[/]"
            )

    def _print_banner(self, ctx: HuntContext, phases: list):
        banner = f"""
[bold green]
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗███╗   ███╗██╗███╗   ██╗██████╗ 
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║████╗ ████║██║████╗  ██║██╔══██╗
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██╔████╔██║██║██╔██╗ ██║██║  ██║
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██║╚██╔╝██║██║██║╚██╗██║██║  ██║
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██║ ╚═╝ ██║██║██║ ╚████║██████╔╝
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝╚═════╝ 
[/]
[dim]AI-Powered Bug Bounty Agent — Hunt smarter, not harder[/]
"""
        console.print(banner)

        mode = "Domain + Subdomains" if ctx.subdomain_mode else "Domain-only"
        if ctx.thorough_mode:
            mode += " | Thorough OWASP"

        console.print(Panel(
            f"[bold]Target:[/] {ctx.target}\n"
            f"[bold]Mode:[/] {mode}\n"
            f"[bold]Scope:[/] {ctx.scope}\n"
            f"[bold]Profile:[/] {ctx.profile}\n"
            f"[bold]Phases:[/] {' → '.join(phases)}",
            title="🎯 Hunt Configuration",
            border_style="green",
        ))

    def _print_summary(self, ctx: HuntContext):
        elapsed = time.time() - ctx.start_time if ctx.start_time else 0

        console.print(f"\n[bold green]{'═' * 60}[/]")
        console.print(f"[bold green]  HUNT COMPLETE[/]")
        console.print(f"[green]{'═' * 60}[/]\n")

        table = Table(title="Results Summary", show_header=True, border_style="green")
        table.add_column("Metric", style="cyan")
        table.add_column("Count", justify="right", style="bold")

        table.add_row("Subdomains", str(len(ctx.subdomains)))
        table.add_row("Live Hosts", str(len(ctx.live_hosts)))
        table.add_row("URLs Collected", str(len(ctx.urls)))
        table.add_row("Parameters", str(len(ctx.parameters)))
        table.add_row("JS Files", str(len(ctx.js_files)))
        table.add_row("Vulnerabilities", f"[red]{len(ctx.vulnerabilities)}[/]")
        table.add_row("Secrets", f"[red]{len(ctx.secrets)}[/]")
        table.add_row("Misconfigurations", f"[yellow]{len(ctx.misconfigs)}[/]")
        table.add_row("Attack Chains", f"[magenta]{len(ctx.attack_chains)}[/]")
        table.add_row("Duration", f"{elapsed:.0f}s")

        console.print(table)

        if ctx.vulnerabilities:
            sev_counts = {}
            for v in ctx.vulnerabilities:
                sev = v.get("severity", "info").lower()
                sev_counts[sev] = sev_counts.get(sev, 0) + 1

            console.print("\n[bold]Severity Breakdown:[/]")
            for sev in ["critical", "high", "medium", "low", "info"]:
                count = sev_counts.get(sev, 0)
                if count:
                    color = {"critical": "red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}.get(sev, "white")
                    console.print(f"  [{color}]● {sev.upper()}: {count}[/]")
