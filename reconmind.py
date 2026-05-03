#!/usr/bin/env python3
"""
ReconMind — AI-Powered Bug Bounty Agent
Usage: python reconmind.py --target example.com
"""

import asyncio
import json
import sys
from pathlib import Path
from datetime import datetime

import click
import yaml
from rich.console import Console
from rich.panel import Panel

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.core.orchestrator import Orchestrator, HuntContext
from src.llm.manager import LLMManager
from src.modules.recon import ReconModule
from src.modules.enum import EnumModule
from src.modules.scan import ScanModule
from src.modules.fuzz import FuzzModule
from src.modules.analyze import AnalyzeModule
from src.modules.report import ReportModule

console = Console()


def load_config(config_path: str) -> dict:
    """Load configuration from YAML file."""
    path = Path(config_path)
    if not path.exists():
        for default in ["configs/config.yaml", "configs/config.example.yaml"]:
            p = Path(__file__).parent / default
            if p.exists():
                path = p
                break
        else:
            console.print("[red]No config file found. Copy configs/config.example.yaml to configs/config.yaml[/]")
            sys.exit(1)

    with open(path) as f:
        return yaml.safe_load(f)


@click.command()
@click.option("--target", "-t", required=False, help="Target domain (e.g., example.com)")
@click.option("--targets", "-T", type=click.Path(exists=True), help="File with list of targets")
@click.option("--project", "-P", default=None, help="Project name for output folder (default: target domain)")
@click.option("--subdomain", is_flag=True, default=False, help="Enable subdomain enumeration (off by default)")
@click.option("--config", "-c", default="configs/config.yaml", help="Config file path")
@click.option("--phases", "-p", default=None, help="Comma-separated phases: recon,enum,scan,fuzz,analyze,report")
@click.option("--scope", "-s", default="standard", type=click.Choice(["narrow", "standard", "wide"]))
@click.option("--profile", default="default", help="Hunting profile: default, quick, deep, api, cloud, mobile_api")
@click.option("--llm", "-l", default=None, type=click.Choice(["ollama", "anthropic", "groq"]), help="LLM backend")
@click.option("--model", "-m", default=None, help="Override LLM model name")
@click.option("--resume", "-r", is_flag=True, help="Resume from last checkpoint")
@click.option("--output", "-o", default=None, help="Output base directory (default: current directory)")
@click.option("--check-tools", is_flag=True, help="Check installed tools and exit")
@click.option("--thorough", is_flag=True, default=False, help="Deep OWASP Top 10 testing (XSS, SQLi, IDOR, SSRF, auth bypass, etc.)")
def main(target, targets, project, subdomain, config, phases, scope, profile, llm, model, resume, output, check_tools, thorough):
    """ReconMind — AI-Powered Bug Bounty Agent

    \b
    By default scans ONLY the main domain (no subdomain enum).
    Use --subdomain to enable subdomain discovery.
    Use --thorough for deep OWASP Top 10 testing.

    \b
    Examples:
        python3 reconmind.py -t example.com                          # Domain only
        python3 reconmind.py -t example.com --subdomain              # With subdomains
        python3 reconmind.py -t example.com -P bugcrowd_hunt         # Custom project name
        python3 reconmind.py -t example.com --thorough               # Deep OWASP testing
        python3 reconmind.py -t example.com --thorough --subdomain   # Full nuclear hunt
        python3 reconmind.py -t example.com --llm anthropic          # Use Claude
    """

    # Load config
    cfg = load_config(config)

    # Override LLM settings
    if llm:
        cfg["llm"]["default"] = llm
    if model:
        backend = llm or cfg["llm"]["default"]
        if backend in cfg["llm"]:
            cfg["llm"][backend]["model"] = model

    # Store flags in config for modules to access
    cfg["_flags"] = {
        "subdomain": subdomain,
        "thorough": thorough,
    }

    # Initialize LLM
    try:
        llm_manager = LLMManager(cfg["llm"])
        backend = llm_manager.get_backend()
        console.print(f"[green]✓ LLM Backend: {cfg['llm']['default']}[/]")
    except RuntimeError as e:
        console.print(f"[red]{e}[/]")
        sys.exit(1)

    # Tool check mode
    if check_tools:
        from src.core.tool_runner import ToolRunner
        runner = ToolRunner(Path("."), cfg.get("scan", {}))
        tools = runner.check_available_tools()
        for name, info in sorted(tools.items()):
            status = "[green]✓ INSTALLED[/]" if info["installed"] else "[red]✗ MISSING[/]"
            console.print(f"  {name:20s} {status}  {info['path']}")
        missing = runner.get_missing_tools()
        if missing:
            console.print(f"\n[yellow]Run ./setup.sh to install missing tools[/]")
        return

    # Validate target
    if not target and not targets:
        console.print("[red]Error: --target or --targets required[/]")
        sys.exit(1)

    # Build target list
    target_list = []
    if targets:
        target_list = [t.strip() for t in Path(targets).read_text().splitlines() if t.strip()]
    elif target:
        target_list = [target]

    # Parse phases
    phase_list = phases.split(",") if phases else None

    # Display mode
    mode_parts = ["Domain-only"]
    if subdomain:
        mode_parts = ["Domain + Subdomains"]
    if thorough:
        mode_parts.append("Thorough OWASP Top 10")
    console.print(f"[cyan]Mode:[/] [bold]{' | '.join(mode_parts)}[/]")

    # Run hunts
    for t in target_list:
        # Output: ./output/project_name/timestamp/
        base_dir = Path(output or ".") / "output"
        project_name = project or t.replace(".", "_").replace("/", "_").replace(":", "_")
        output_dir = base_dir / project_name / datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir.mkdir(parents=True, exist_ok=True)

        console.print(f"[green]✓ Output:[/] {output_dir.resolve()}")

        # Initialize orchestrator
        orch = Orchestrator(cfg, llm_manager, output_dir)

        # Register modules
        orch.register_module("recon", ReconModule())
        orch.register_module("enum", EnumModule())
        orch.register_module("scan", ScanModule())
        orch.register_module("fuzz", FuzzModule())
        orch.register_module("analyze", AnalyzeModule())
        orch.register_module("report", ReportModule())

        # Resume?
        resume_ctx = None
        if resume:
            project_dir = base_dir / project_name
            checkpoints = sorted(project_dir.glob("*/checkpoint.json"), reverse=True)
            if checkpoints:
                resume_ctx = HuntContext.from_dict(json.loads(checkpoints[0].read_text()))
                console.print(f"[green]✓ Resuming from: {checkpoints[0]}[/]")
            else:
                console.print("[yellow]No checkpoint found. Starting fresh.[/]")

        # Execute
        try:
            ctx = asyncio.run(orch.hunt(
                target=t,
                phases=phase_list,
                scope=scope,
                profile=profile,
                resume_ctx=resume_ctx,
            ))

            console.print(Panel(
                f"[bold]Output:[/] {output_dir.resolve()}\n"
                f"[bold]Report:[/] {(output_dir / 'report' / 'EXECUTIVE_SUMMARY.md').resolve()}",
                title="✅ Hunt Complete",
                border_style="green",
            ))

        except KeyboardInterrupt:
            console.print("\n[yellow]Hunt interrupted. Progress saved to checkpoint.[/]")
        except Exception as e:
            console.print(f"\n[red]Hunt failed: {e}[/]")
            import traceback
            traceback.print_exc()


if __name__ == "__main__":
    main()
