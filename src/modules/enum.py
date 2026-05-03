"""
ReconMind — Phase 2: Active Enumeration
Probe live hosts, discover ports, crawl for endpoints, fingerprint tech stacks.
"""

import asyncio
import json
from pathlib import Path

from .base import BaseModule, HuntContext
from ..core.tool_runner import ToolRunner
from ..llm.manager import LLMManager


class EnumModule(BaseModule):
    name = "enum"

    async def execute(self, ctx: HuntContext, runner: ToolRunner, llm: LLMManager) -> HuntContext:
        self.log("Starting active enumeration...", "bold")

        if not ctx.subdomains:
            self.log("No subdomains to enumerate. Skipping.", "yellow")
            return ctx

        # Save subdomain list for tool input
        sub_file = runner.save_output("enum/input_subs.txt", "\n".join(ctx.subdomains))

        # ── 1. HTTP Probing (httpx) ──
        self.log_tool("httpx", "running")
        result = await runner.run(
            "httpx",
            [
                "-l", str(sub_file),
                "-silent",
                "-json",
                "-status-code",
                "-title",
                "-tech-detect",
                "-cdn",
                "-follow-redirects",
                "-threads", "50",
                "-timeout", "10",
            ],
            parse_json=True,
            timeout=600,
        )
        if result.success:
            for entry in result.parsed_data:
                host = entry.get("url", entry.get("input", ""))
                if host:
                    ctx.live_hosts.append(host)
                    # Capture tech stack
                    tech = entry.get("tech", [])
                    if tech:
                        ctx.technologies[host] = tech
            
            ctx.live_hosts = list(set(ctx.live_hosts))
            self.log_tool("httpx", "done")
            self.log_found(len(ctx.live_hosts), "live hosts")
            self.log_found(len(ctx.technologies), "hosts with tech detected")

            runner.save_output("enum/live_hosts.txt", "\n".join(ctx.live_hosts))
            runner.save_json("enum/httpx_results.json", result.parsed_data)
        else:
            self.log_tool("httpx", "fail" if "not found" not in result.error else "skip")

        if not ctx.live_hosts:
            self.log("No live hosts found. Skipping further enumeration.", "yellow")
            return ctx

        # ── 2. Port Scanning (naabu) ──
        self.log_tool("naabu", "running")
        hosts_file = runner.save_output("enum/live_hosts_raw.txt",
                                         "\n".join(self._extract_hostnames(ctx.live_hosts)))
        result = await runner.run(
            "naabu",
            [
                "-list", str(hosts_file),
                "-top-ports", "1000",
                "-silent",
                "-json",
                "-rate", "500",
            ],
            parse_json=True,
            timeout=600,
        )
        if result.success:
            for entry in result.parsed_data:
                host = entry.get("host", entry.get("ip", ""))
                port = entry.get("port", 0)
                if host and port:
                    if host not in ctx.open_ports:
                        ctx.open_ports[host] = []
                    ctx.open_ports[host].append(port)

            total_ports = sum(len(p) for p in ctx.open_ports.values())
            self.log_tool("naabu", "done")
            self.log_found(total_ports, f"open ports across {len(ctx.open_ports)} hosts")
            runner.save_json("enum/ports.json", ctx.open_ports)
        else:
            self.log_tool("naabu", "fail" if "not found" not in result.error else "skip")

        # ── 3. Web Crawling (katana) ──
        self.log_tool("katana", "running")
        live_file = runner.save_output("enum/crawl_input.txt", "\n".join(ctx.live_hosts[:100]))
        result = await runner.run(
            "katana",
            [
                "-list", str(live_file),
                "-silent",
                "-jc",                    # JavaScript crawling
                "-d", "3",               # Depth
                "-ct", "60",             # Crawl timeout
                "-aff",                  # Auto form fill
                "-ef", "css,png,jpg,jpeg,gif,svg,woff,woff2,ttf,eot,ico",
                "-json",
            ],
            parse_json=True,
            timeout=600,
        )
        if result.success:
            crawled_urls = set()
            crawled_endpoints = set()
            for entry in result.parsed_data:
                url = entry.get("request", {}).get("endpoint", entry.get("url", ""))
                if url:
                    crawled_urls.add(url)
                    # Extract API-like endpoints
                    if any(p in url.lower() for p in ["/api/", "/v1/", "/v2/", "/graphql", "/rest/", "/ws/"]):
                        crawled_endpoints.add(url)

            ctx.urls = list(set(ctx.urls) | crawled_urls)
            ctx.endpoints = list(crawled_endpoints)

            # Update parameterized URLs
            new_params = [u for u in crawled_urls if "?" in u and "=" in u]
            ctx.parameters = list(set(ctx.parameters + new_params))

            # Update JS files
            new_js = [u for u in crawled_urls if u.endswith(".js")]
            ctx.js_files = list(set(ctx.js_files + new_js))

            self.log_tool("katana", "done")
            self.log_found(len(crawled_urls), "crawled URLs")
            self.log_found(len(crawled_endpoints), "API endpoints")
        else:
            self.log_tool("katana", "fail" if "not found" not in result.error else "skip")

        # ── 4. Parameter Discovery (paramspider) ──
        self.log_tool("paramspider", "running")
        result = await runner.run(
            "paramspider",
            ["-d", ctx.target, "--level", "high", "-s"],
            parse_lines=True,
            timeout=300,
        )
        if result.success:
            new_params = [l for l in result.parsed_data if "=" in l]
            ctx.parameters = list(set(ctx.parameters + new_params))
            self.log_tool("paramspider", "done")
            self.log_found(len(new_params), "parameters via paramspider")
        else:
            self.log_tool("paramspider", "fail" if "not found" not in result.error else "skip")

        runner.save_output("enum/all_params.txt", "\n".join(ctx.parameters[:5000]))
        runner.save_output("enum/endpoints.txt", "\n".join(ctx.endpoints))

        # ── 5. Directory Bruteforce on Key Targets (ffuf) ──
        # Only brute main domain + interesting subdomains (max 5)
        interesting = await self._pick_interesting_hosts(ctx, llm)
        self.log(f"Running directory brute on {len(interesting)} interesting hosts")

        for host in interesting[:5]:
            self.log_tool(f"ffuf → {host}", "running")
            result = await runner.run(
                "ffuf",
                [
                    "-u", f"{host}/FUZZ",
                    "-w", "/usr/share/wordlists/dirb/common.txt",
                    "-mc", "200,201,204,301,302,307,401,403,405",
                    "-t", "50",
                    "-timeout", "10",
                    "-json",
                    "-s",
                ],
                parse_json=True,
                timeout=180,
            )
            if result.success and result.parsed_data:
                for entry in result.parsed_data:
                    found_url = entry.get("url", "")
                    status = entry.get("status", 0)
                    if found_url:
                        ctx.urls.append(found_url)
                        # Flag interesting findings
                        if any(p in found_url.lower() for p in [
                            "admin", "backup", ".env", "config", "debug",
                            "phpinfo", ".git", "swagger", "graphql",
                            "wp-admin", "elmah", "trace.axd",
                        ]):
                            ctx.misconfigs.append({
                                "type": "interesting_path",
                                "url": found_url,
                                "status": status,
                                "severity": "medium",
                            })
                self.log_tool(f"ffuf → {host}", "done")
            else:
                self.log_tool(f"ffuf → {host}", "skip")

        # ── 6. AI Analysis of Enumeration Results ──
        self.log_tool("AI enum analysis", "running")
        try:
            analysis = await llm.analyze_security(
                f"""Live hosts: {len(ctx.live_hosts)}
Tech stacks detected: {json.dumps(dict(list(ctx.technologies.items())[:20]), indent=2)}
Open ports (sample): {json.dumps(dict(list(ctx.open_ports.items())[:10]), indent=2)}
API endpoints found: {ctx.endpoints[:30]}
Interesting paths: {[m for m in ctx.misconfigs if m.get('type') == 'interesting_path'][:10]}
JS files: {ctx.js_files[:20]}""",
                "Analyze this enumeration data. Identify:\n"
                "1. High-value targets (admin panels, debug endpoints, old API versions)\n"
                "2. Technology-specific vulnerabilities to test\n"
                "3. Hosts that look like development/staging (likely less hardened)\n"
                "4. Unusual port combinations that suggest specific services\n"
                "5. Priority targets for the scanning phase",
            )
            ctx.ai_observations.append({"phase": "enum", "analysis": analysis})
            self.log_tool("AI enum analysis", "done")
        except Exception as e:
            self.log(f"AI analysis skipped: {e}", "dim")

        return ctx

    async def _pick_interesting_hosts(self, ctx: HuntContext, llm: LLMManager) -> list:
        """Use AI to pick the most interesting hosts for directory brute."""
        if len(ctx.live_hosts) <= 5:
            return ctx.live_hosts

        try:
            resp = await llm.query(
                f"From these live hosts, pick the top 5 most likely to have vulnerabilities "
                f"(prioritize dev/staging, admin panels, API endpoints, non-CDN hosts):\n\n"
                + "\n".join(ctx.live_hosts[:50])
                + "\n\nRespond with JSON: {{\"hosts\": [\"host1\", \"host2\", ...]}}",
                json_mode=True,
            )
            import json
            data = json.loads(resp)
            return data.get("hosts", ctx.live_hosts[:5])
        except Exception:
            # Fallback: pick hosts with interesting keywords
            priority_keywords = ["api", "dev", "staging", "admin", "test", "beta", "internal"]
            interesting = [h for h in ctx.live_hosts if any(k in h.lower() for k in priority_keywords)]
            return (interesting + ctx.live_hosts)[:5]

    def _extract_hostnames(self, urls: list) -> list:
        """Extract hostnames from URLs."""
        from urllib.parse import urlparse
        hosts = set()
        for url in urls:
            try:
                parsed = urlparse(url)
                if parsed.hostname:
                    hosts.add(parsed.hostname)
            except Exception:
                hosts.add(url)
        return list(hosts)
