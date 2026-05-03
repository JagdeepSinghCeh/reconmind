"""
ReconMind — Phase 7: Report Generation
Produces platform-ready bug bounty reports (HackerOne, Bugcrowd, Intigriti format).
"""

import json
import time
from datetime import datetime
from pathlib import Path

from .base import BaseModule, HuntContext
from ..core.tool_runner import ToolRunner
from ..llm.manager import LLMManager


class ReportModule(BaseModule):
    name = "report"

    async def execute(self, ctx: HuntContext, runner: ToolRunner, llm: LLMManager) -> HuntContext:
        self.log("Generating reports...", "bold")

        # ── 1. Generate Individual Vulnerability Reports ──
        reportable = [v for v in ctx.vulnerabilities
                      if v.get("ai_valid", True)
                      and v.get("severity", "info") in ("critical", "high", "medium")]

        self.log(f"Generating reports for {len(reportable)} reportable vulnerabilities")

        for i, vuln in enumerate(reportable):
            self.log_tool(f"Report {i+1}/{len(reportable)}: {vuln['name']}", "running")
            try:
                report = await self._generate_vuln_report(vuln, ctx, llm)
                filename = f"report/vuln_{i+1}_{self._safe_filename(vuln['name'])}.md"
                runner.save_output(filename, report)
                self.log_tool(f"Report {i+1}", "done")
            except Exception as e:
                self.log(f"Report generation failed for {vuln['name']}: {e}", "red")

        # ── 2. Generate Executive Summary ──
        self.log_tool("Executive summary", "running")
        summary = await self._generate_summary(ctx, llm)
        runner.save_output("report/EXECUTIVE_SUMMARY.md", summary)
        self.log_tool("Executive summary", "done")

        # ── 3. Generate Attack Chain Reports ──
        if ctx.attack_chains:
            self.log_tool("Attack chain reports", "running")
            for i, chain in enumerate(ctx.attack_chains):
                try:
                    chain_report = await self._generate_chain_report(chain, ctx, llm)
                    filename = f"report/chain_{i+1}_{self._safe_filename(chain.get('name', 'unknown'))}.md"
                    runner.save_output(filename, chain_report)
                except Exception:
                    pass
            self.log_tool("Attack chain reports", "done")

        # ── 4. Save Raw Data ──
        runner.save_json("report/raw_data.json", ctx.to_dict())

        self.log(f"\n[bold green]✓ All reports saved to {runner.output_dir / 'report/'}[/]")
        return ctx

    async def _generate_vuln_report(self, vuln: dict, ctx: HuntContext, llm: LLMManager) -> str:
        """Generate a platform-ready vulnerability report using AI."""
        try:
            resp = await llm.query(
                f"""Generate a professional bug bounty report for this vulnerability.

Vulnerability data:
{json.dumps(vuln, indent=2)}

Target context:
- Domain: {ctx.target}
- Technologies: {json.dumps(ctx.technologies.get(vuln.get('host', ''), []))}

Write the report in this EXACT format:

# [Vulnerability Title]

## Summary
[2-3 sentence overview of the vulnerability and its impact]

## Severity
[CVSS v3.1 score and vector string]
Rating: [Critical/High/Medium/Low]

## Affected Asset
[Specific URL/endpoint/parameter]

## Steps to Reproduce
1. [Step 1]
2. [Step 2]
3. [Step 3]
...

## Proof of Concept
```
[cURL command or request/response showing the vulnerability]
```

## Impact
[Detailed impact description — what can an attacker do?]

## Remediation
[Specific fix recommendations]

## References
[Relevant CVEs, CWEs, OWASP references]

Make the report clear, professional, and ready to submit on HackerOne/Bugcrowd.
Use the actual data provided, don't make up URLs or responses.
If verification is needed, note that clearly.
""",
            )
            return resp
        except Exception:
            # Fallback: basic template
            return self._basic_report_template(vuln)

    async def _generate_chain_report(self, chain: dict, ctx: HuntContext, llm: LLMManager) -> str:
        """Generate a report for an attack chain."""
        try:
            resp = await llm.query(
                f"""Generate a bug bounty report for this ATTACK CHAIN.
Attack chains demonstrate how multiple lower-severity findings combine for critical impact.

Chain data:
{json.dumps(chain, indent=2)}

Target: {ctx.target}

Write a compelling report showing:
1. Each step in the chain with evidence
2. How they connect
3. The cumulative impact
4. Why this is more severe than individual findings

Format as a professional HackerOne/Bugcrowd report.
""",
            )
            return resp
        except Exception:
            return f"# Attack Chain: {chain.get('name', 'Unknown')}\n\n{json.dumps(chain, indent=2)}"

    async def _generate_summary(self, ctx: HuntContext, llm: LLMManager) -> str:
        """Generate an executive summary of the entire hunt."""
        elapsed = time.time() - ctx.start_time if ctx.start_time else 0

        severity_counts = {}
        for v in ctx.vulnerabilities:
            if v.get("ai_valid", True):
                s = v.get("severity", "info")
                severity_counts[s] = severity_counts.get(s, 0) + 1

        # AI-generated summary
        try:
            ai_summary = await llm.query(
                f"""Write an executive summary for this bug bounty hunting engagement.

Target: {ctx.target}
Duration: {elapsed:.0f} seconds
Subdomains found: {len(ctx.subdomains)}
Live hosts: {len(ctx.live_hosts)}
URLs collected: {len(ctx.urls)}
Vulnerabilities: {json.dumps(severity_counts)}
Attack chains: {len(ctx.attack_chains)}

Key findings:
{json.dumps([v['name'] + ' [' + v.get('severity','info').upper() + '] @ ' + v.get('host','')
             for v in ctx.vulnerabilities if v.get('ai_valid', True)][:15])}

AI Observations:
{json.dumps([obs.get('analysis', '')[:200] for obs in ctx.ai_observations[:5]])}

Write a professional executive summary covering:
1. Scope and methodology
2. Key findings (prioritized)
3. Risk assessment
4. Recommendations
5. What needs further investigation

Keep it concise but thorough.
""",
            )
        except Exception:
            ai_summary = ""

        # Build the full summary document
        report = f"""# ReconMind — Hunt Report
## Target: {ctx.target}
**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}
**Duration:** {elapsed:.0f} seconds
**Profile:** {ctx.profile}

---

## Statistics

| Metric | Count |
|--------|-------|
| Subdomains | {len(ctx.subdomains)} |
| Live Hosts | {len(ctx.live_hosts)} |
| URLs Collected | {len(ctx.urls)} |
| Parameters | {len(ctx.parameters)} |
| JS Files | {len(ctx.js_files)} |
| API Endpoints | {len(ctx.endpoints)} |

## Vulnerability Summary

| Severity | Count |
|----------|-------|
| Critical | {severity_counts.get('critical', 0)} |
| High | {severity_counts.get('high', 0)} |
| Medium | {severity_counts.get('medium', 0)} |
| Low | {severity_counts.get('low', 0)} |
| Info | {severity_counts.get('info', 0)} |

## Attack Chains: {len(ctx.attack_chains)}

---

{ai_summary}

---

## Phase Timings

| Phase | Duration |
|-------|----------|
"""
        for phase, duration in ctx.phase_timings.items():
            report += f"| {phase} | {duration:.1f}s |\n"

        report += f"""
---

## All Findings

"""
        for i, v in enumerate(ctx.vulnerabilities):
            if v.get("ai_valid", True):
                report += (f"### {i+1}. [{v.get('severity', 'info').upper()}] {v.get('name', 'Unknown')}\n"
                          f"- **Host:** {v.get('host', 'N/A')}\n"
                          f"- **Source:** {v.get('source', 'N/A')}\n"
                          f"- **Confidence:** {v.get('ai_confidence', 'N/A')}\n\n")

        if ctx.errors:
            report += "\n## Errors Encountered\n\n"
            for err in ctx.errors:
                report += f"- {err}\n"

        report += "\n---\n*Generated by ReconMind — AI-Powered Bug Bounty Agent*\n"
        return report

    def _basic_report_template(self, vuln: dict) -> str:
        """Fallback basic report template."""
        return f"""# {vuln.get('name', 'Unknown Vulnerability')}

## Severity: {vuln.get('severity', 'info').upper()}

## Affected Asset
{vuln.get('host', 'N/A')}

## Description
{vuln.get('description', 'No description available.')}

## Evidence
- Source: {vuln.get('source', 'N/A')}
- Parameter: {vuln.get('param', 'N/A')}
- Payload: {vuln.get('payload', 'N/A')}

## Raw Data
```json
{json.dumps(vuln, indent=2)}
```

---
*Needs manual verification and PoC development.*
"""

    def _safe_filename(self, name: str) -> str:
        """Convert a name to a safe filename."""
        import re
        safe = re.sub(r'[^a-zA-Z0-9_-]', '_', name.lower())
        return safe[:50]
