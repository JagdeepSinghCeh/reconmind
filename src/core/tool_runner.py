"""
ReconMind — Tool Runner
Safely executes external security tools, captures output, handles errors.
"""

import asyncio
import json
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from rich.console import Console

console = Console()


@dataclass
class ToolResult:
    """Result from running an external tool."""
    tool: str
    command: str
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    duration: float = 0.0
    parsed_data: list = field(default_factory=list)
    success: bool = True
    error: str = ""


class ToolRunner:
    """Manages execution of external security tools."""

    # Tool name → binary name mapping
    TOOL_BINARIES = {
        "subfinder": "subfinder",
        "amass": "amass",
        "httpx": "httpx",
        "naabu": "naabu",
        "nuclei": "nuclei",
        "ffuf": "ffuf",
        "katana": "katana",
        "gau": "gau",
        "waybackurls": "waybackurls",
        "dalfox": "dalfox",
        "paramspider": "paramspider",
        "gf": "gf",
        "qsreplace": "qsreplace",
        "whatweb": "whatweb",
        "secretfinder": "SecretFinder.py",
        "trufflehog": "trufflehog",
        "cloud_enum": "cloud_enum.py",
        "nikto": "nikto",
        "sqlmap": "sqlmap",
    }

    def __init__(self, output_dir: Path, config: dict):
        self.output_dir = output_dir
        self.config = config
        self.timeout = config.get("timeout", 300)
        self._available_tools: Optional[dict] = None

    def check_available_tools(self) -> dict:
        """Check which tools are installed and available."""
        if self._available_tools is not None:
            return self._available_tools

        available = {}
        for name, binary in self.TOOL_BINARIES.items():
            path = shutil.which(binary)
            available[name] = {
                "installed": path is not None,
                "path": path or "NOT FOUND",
            }
        self._available_tools = available
        return available

    def get_missing_tools(self) -> list:
        """Return list of tools that are not installed."""
        tools = self.check_available_tools()
        return [name for name, info in tools.items() if not info["installed"]]

    async def run(
        self,
        tool: str,
        args: list[str],
        timeout: Optional[int] = None,
        parse_json: bool = False,
        parse_lines: bool = False,
        input_data: Optional[str] = None,
    ) -> ToolResult:
        """
        Run an external tool asynchronously.
        
        Args:
            tool: Tool name (key from TOOL_BINARIES)
            args: Command arguments
            timeout: Override default timeout
            parse_json: Try to parse stdout as JSON/JSONL
            parse_lines: Split stdout into lines as data
            input_data: Data to pipe to stdin
        """
        binary = self.TOOL_BINARIES.get(tool, tool)
        cmd = [binary] + args
        cmd_str = " ".join(cmd)

        result = ToolResult(tool=tool, command=cmd_str)
        start = time.time()

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.PIPE if input_data else None,
            )

            stdin_bytes = input_data.encode() if input_data else None
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=timeout or self.timeout,
            )

            result.stdout = stdout.decode(errors="replace").strip()
            result.stderr = stderr.decode(errors="replace").strip()
            result.returncode = proc.returncode
            result.duration = time.time() - start
            result.success = proc.returncode == 0

            # Parse output
            if parse_json and result.stdout:
                result.parsed_data = self._parse_json_output(result.stdout)
            elif parse_lines and result.stdout:
                result.parsed_data = [
                    line.strip()
                    for line in result.stdout.splitlines()
                    if line.strip()
                ]

        except asyncio.TimeoutError:
            result.success = False
            result.error = f"Timeout after {timeout or self.timeout}s"
            result.duration = time.time() - start

        except FileNotFoundError:
            result.success = False
            result.error = f"Tool '{binary}' not found. Install it first."
            result.duration = time.time() - start

        except Exception as e:
            result.success = False
            result.error = str(e)
            result.duration = time.time() - start

        return result

    async def run_pipeline(self, commands: list[dict]) -> list[ToolResult]:
        """Run multiple tool commands, optionally piping output between them."""
        results = []
        prev_output = None

        for cmd in commands:
            if prev_output and cmd.get("pipe_input", False):
                cmd["input_data"] = prev_output

            result = await self.run(**{k: v for k, v in cmd.items() if k != "pipe_input"})
            results.append(result)
            prev_output = result.stdout if result.success else None

            # Stop pipeline on critical failure
            if not result.success and cmd.get("critical", False):
                break

        return results

    def _parse_json_output(self, output: str) -> list:
        """Parse JSON or JSONL output from tools."""
        data = []

        # Try as single JSON
        try:
            parsed = json.loads(output)
            if isinstance(parsed, list):
                return parsed
            return [parsed]
        except json.JSONDecodeError:
            pass

        # Try as JSONL (one JSON object per line)
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data.append(json.loads(line))
            except json.JSONDecodeError:
                continue

        return data

    def save_output(self, filename: str, data: str) -> Path:
        """Save tool output to file."""
        filepath = self.output_dir / filename
        filepath.parent.mkdir(parents=True, exist_ok=True)
        filepath.write_text(data)
        return filepath

    def save_json(self, filename: str, data) -> Path:
        """Save parsed data as JSON."""
        filepath = self.output_dir / filename
        filepath.parent.mkdir(parents=True, exist_ok=True)
        filepath.write_text(json.dumps(data, indent=2))
        return filepath
