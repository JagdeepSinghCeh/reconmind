"""
ReconMind — Phase 1: Passive Reconnaissance
Domain-only by default. Subdomain enum only with --subdomain flag.
"""

import asyncio
import json
import re
from urllib.parse import urlparse

import httpx

from .base import BaseModule, HuntContext
from ..core.tool_runner import ToolRunner, ToolResult
from ..llm.manager import LLMManager


class ReconModule(BaseModule):
    name = "recon"

    async def execute(self, ctx: HuntContext, runner: ToolRunner, llm: LLMManager) -> HuntContext:
        self.log("Starting passive reconnaissance...", "bold")

        # ═══════════════════════════════════════════
        # SUBDOMAIN ENUMERATION (only if --subdomain)
        # ═══════════════════════════════════════════
        if ctx.subdomain_mode:
            self.log("[bold green]Subdomain mode enabled[/] — enumerating subdomains...")
            subdomains = set()

            # subfinder
            self.log_tool("subfinder", "running")
            result = await runner.run(
                "subfinder",
                ["-d", ctx.target, "-silent", "-all", "-recursive"],
                parse_lines=True,
                timeout=300,
            )
            if result.success:
                subdomains.update(result.parsed_data)
                self.log_tool("subfinder", "done")
                self.log_found(len(result.parsed_data), "subdomains via subfinder")
            else:
                self.log_tool("subfinder", "fail" if "not found" not in result.error else "skip")

            # amass passive
            self.log_tool("amass (passive)", "running")
            result = await runner.run(
                "amass",
                ["enum", "-passive", "-d", ctx.target, "-silent"],
                parse_lines=True,
                timeout=600,
            )
            if result.success:
                subdomains.update(result.parsed_data)
                self.log_tool("amass", "done")
                self.log_found(len(result.parsed_data), "subdomains via amass")
            else:
                self.log_tool("amass", "fail" if "not found" not in result.error else "skip")

            # crt.sh
            self.log_tool("crt.sh", "running")
            crt_subs = await self._crtsh_enum(ctx.target)
            subdomains.update(crt_subs)
            self.log_tool("crt.sh", "done")
            self.log_found(len(crt_subs), "subdomains via crt.sh")

            # Filter and deduplicate
            subdomains = self._filter_subdomains(subdomains, ctx.target)
            ctx.subdomains = sorted(subdomains)
            self.log_found(len(ctx.subdomains), "total unique subdomains")
            runner.save_output("recon/subdomains.txt", "\n".join(ctx.subdomains))

            # DNS resolution
            self.log_tool("DNS resolution", "running")
            ctx.subdomains = await self._resolve_dns(ctx.subdomains)
            self.log_tool("DNS resolution", "done")
            self.log_found(len(ctx.subdomains), "resolving subdomains")
        else:
            # ═══════════════════════════════════════
            # DOMAIN-ONLY MODE (default)
            # ═══════════════════════════════════════
            self.log("[bold yellow]Domain-only mode[/] — scanning main target only (use --subdomain to expand)")
            ctx.subdomains = [ctx.target]
            runner.save_output("recon/subdomains.txt", ctx.target)

        # ═══════════════════════════════════════════
        # HISTORICAL URL HARVESTING (always runs)
        # ═══════════════════════════════════════════
        urls = set()

        # gau
        self.log_tool("gau", "running")
        gau_args = ["--threads", "5"]
        if ctx.subdomain_mode:
            gau_args.append("--subs")
        gau_args.append(ctx.target)

        result = await runner.run("gau", gau_args, parse_lines=True, timeout=300)
        if result.success:
            urls.update(result.parsed_data)
            self.log_tool("gau", "done")
            self.log_found(len(result.parsed_data), "URLs via gau")
        else:
            self.log_tool("gau", "fail" if "not found" not in result.error else "skip")

        # waybackurls
        self.log_tool("waybackurls", "running")
        result = await runner.run("waybackurls", [ctx.target], parse_lines=True, timeout=300)
        if result.success:
            urls.update(result.parsed_data)
            self.log_tool("waybackurls", "done")
            self.log_found(len(result.parsed_data), "URLs via waybackurls")
        else:
            self.log_tool("waybackurls", "fail" if "not found" not in result.error else "skip")

        # Filter and classify
        ctx.urls = list(urls)[:10000]
        ctx.js_files = [u for u in ctx.urls if u.endswith(".js")]
        ctx.parameters = self._extract_parameterized_urls(ctx.urls)

        self.log_found(len(ctx.urls), "historical URLs")
        self.log_found(len(ctx.js_files), "JavaScript files")
        self.log_found(len(ctx.parameters), "parameterized URLs")

        runner.save_output("recon/urls.txt", "\n".join(ctx.urls[:5000]))
        runner.save_output("recon/js_files.txt", "\n".join(ctx.js_files))
        runner.save_output("recon/params.txt", "\n".join(ctx.parameters[:2000]))

        # ═══════════════════════════════════════════
        # SECRET SCANNING (GitHub)
        # ═══════════════════════════════════════════
        self.log_tool("trufflehog (GitHub)", "running")
        result = await runner.run(
            "trufflehog",
            ["github", "--org", ctx.target.split(".")[0], "--only-verified", "--json"],
            parse_json=True,
            timeout=300,
        )
        if result.success and result.parsed_data:
            ctx.secrets.extend([
                {
                    "source": "github",
                    "type": s.get("DetectorName", "unknown"),
                    "raw": s.get("Raw", "")[:50] + "...",
                    "file": s.get("SourceMetadata", {}).get("Data", {}).get("Github", {}).get("file", ""),
                }
                for s in result.parsed_data
            ])
            self.log_found(len(result.parsed_data), "verified secrets on GitHub")
            self.log_tool("trufflehog", "done")
        else:
            self.log_tool("trufflehog", "skip")

        # ═══════════════════════════════════════════
        # AI ANALYSIS
        # ═══════════════════════════════════════════
        self.log_tool("AI recon analysis", "running")
        try:
            analysis = await llm.analyze_security(
                ctx.summary(),
                "Analyze this passive recon data. Identify:\n"
                "1. Interesting subdomains or URL patterns (dev, staging, admin, api, internal)\n"
                "2. Technology patterns from URLs (frameworks, languages, CMS)\n"
                "3. Potential attack surface areas to focus on\n"
                "4. Quick wins visible from URL patterns (backup files, config files, debug endpoints)\n"
                "5. Suggested Google dorks for deeper recon",
            )
            ctx.ai_observations.append({"phase": "recon", "analysis": analysis})
            self.log_tool("AI recon analysis", "done")
        except Exception as e:
            self.log(f"AI analysis skipped: {e}", "dim")

        return ctx

    async def _crtsh_enum(self, domain: str) -> set:
        subs = set()
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
                if resp.status_code == 200:
                    for entry in resp.json():
                        name = entry.get("name_value", "")
                        for sub in name.split("\n"):
                            sub = sub.strip().lower()
                            if sub and "*" not in sub:
                                subs.add(sub)
        except Exception:
            pass
        return subs

    def _filter_subdomains(self, subs: set, target: str) -> set:
        valid = set()
        for sub in subs:
            sub = sub.strip().lower().rstrip(".")
            if not sub:
                continue
            if not sub.endswith(f".{target}") and sub != target:
                continue
            if re.match(r'^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$', sub):
                valid.add(sub)
        return valid

    async def _resolve_dns(self, subdomains: list) -> list:
        resolving = []
        sem = asyncio.Semaphore(50)

        async def check(sub):
            async with sem:
                try:
                    loop = asyncio.get_event_loop()
                    await asyncio.wait_for(loop.getaddrinfo(sub, None), timeout=5)
                    resolving.append(sub)
                except Exception:
                    pass

        await asyncio.gather(*[check(s) for s in subdomains])
        return sorted(resolving)

    def _extract_parameterized_urls(self, urls: list) -> list:
        param_urls = []
        for url in urls:
            if "?" in url and "=" in url:
                param_urls.append(url)
        return list(set(param_urls))
