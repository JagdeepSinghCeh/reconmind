"""
ReconMind — Phase 5: AI Analysis
The phase where the AI brain earns its keep. Deep analysis, correlation,
attack chain identification, false positive filtering, and prioritization.
"""

import json

from .base import BaseModule, HuntContext
from ..core.tool_runner import ToolRunner
from ..llm.manager import LLMManager


class AnalyzeModule(BaseModule):
    name = "analyze"

    async def execute(self, ctx: HuntContext, runner: ToolRunner, llm: LLMManager) -> HuntContext:
        self.log("Starting AI deep analysis...", "bold")

        # ── 1. Deduplicate Vulnerabilities ──
        self.log_tool("Deduplication", "running")
        before = len(ctx.vulnerabilities)
        ctx.vulnerabilities = self._deduplicate(ctx.vulnerabilities)
        self.log(f"Deduplicated: {before} → {len(ctx.vulnerabilities)} unique findings")
        self.log_tool("Deduplication", "done")

        # ── 2. False Positive Filtering ──
        self.log_tool("AI false positive filter", "running")
        try:
            vulns_json = json.dumps(ctx.vulnerabilities[:40], indent=2)
            resp = await llm.query(
                f"""Review these vulnerability findings and identify likely false positives.

Findings:
{vulns_json}

For each finding, assess:
1. Is this a real vulnerability or likely a false positive?
2. What's the confidence level (high/medium/low)?
3. What evidence supports or contradicts this being real?

Respond with JSON:
{{
    "assessments": [
        {{
            "index": 0,
            "is_valid": true,
            "confidence": "high",
            "reasoning": "...",
            "adjusted_severity": "critical|high|medium|low|info"
        }}
    ]
}}""",
                json_mode=True,
            )
            assessments = json.loads(resp)

            for assessment in assessments.get("assessments", []):
                idx = assessment.get("index", -1)
                if 0 <= idx < len(ctx.vulnerabilities):
                    ctx.vulnerabilities[idx]["ai_confidence"] = assessment.get("confidence", "unknown")
                    ctx.vulnerabilities[idx]["ai_valid"] = assessment.get("is_valid", True)
                    ctx.vulnerabilities[idx]["ai_reasoning"] = assessment.get("reasoning", "")
                    if assessment.get("adjusted_severity"):
                        ctx.vulnerabilities[idx]["severity"] = assessment["adjusted_severity"]

            # Filter out likely false positives (keep for reference but mark)
            valid_count = sum(1 for v in ctx.vulnerabilities if v.get("ai_valid", True))
            self.log(f"AI validated: {valid_count}/{len(ctx.vulnerabilities)} findings likely real")
            self.log_tool("AI false positive filter", "done")
        except Exception as e:
            self.log(f"False positive filtering skipped: {e}", "dim")

        # ── 3. Attack Chain Analysis ──
        self.log_tool("Attack chain analysis", "running")
        try:
            all_findings = {
                "vulnerabilities": [
                    {"name": v["name"], "severity": v["severity"],
                     "host": v.get("host", ""), "type": v.get("type", ""),
                     "param": v.get("param", "")}
                    for v in ctx.vulnerabilities if v.get("ai_valid", True)
                ],
                "misconfigurations": ctx.misconfigs[:20],
                "technologies": dict(list(ctx.technologies.items())[:15]),
                "api_endpoints": ctx.endpoints[:20],
                "secrets": [{"type": s.get("type"), "source": s.get("source")} for s in ctx.secrets],
            }

            resp = await llm.query(
                f"""As a senior penetration tester, analyze these findings for ATTACK CHAINS.

An attack chain combines multiple findings into a higher-impact exploit path.
Examples:
- Open Redirect + OAuth misconfiguration = Token theft
- SSRF + Cloud metadata = AWS credential leak
- XSS + Missing CSP + Session cookie without HttpOnly = Session hijacking
- Information disclosure + IDOR = Mass data exfiltration
- Subdomain takeover + Cookie scoping = Session hijacking on main domain

All findings:
{json.dumps(all_findings, indent=2)}

Identify ALL possible attack chains. Be creative but realistic.

Respond with JSON:
{{
    "chains": [
        {{
            "name": "Descriptive chain name",
            "steps": ["Step 1: ...", "Step 2: ...", "Step 3: ..."],
            "findings_used": ["finding1", "finding2"],
            "impact": "What an attacker could achieve",
            "severity": "critical|high|medium",
            "likelihood": "high|medium|low",
            "poc_outline": "Brief outline of how to demonstrate this"
        }}
    ],
    "manual_tests_recommended": [
        {{
            "test": "What to test",
            "why": "Why this might reveal something",
            "how": "How to do it"
        }}
    ]
}}""",
                json_mode=True,
            )

            chain_data = json.loads(resp)
            if chain_data.get("chains"):
                ctx.attack_chains = chain_data["chains"]
                self.log_found(len(ctx.attack_chains), "attack chains identified")

            if chain_data.get("manual_tests_recommended"):
                ctx.ai_observations.append({
                    "phase": "analyze",
                    "manual_tests": chain_data["manual_tests_recommended"],
                })
                self.log_found(len(chain_data["manual_tests_recommended"]), "manual tests recommended")

            self.log_tool("Attack chain analysis", "done")
        except Exception as e:
            self.log(f"Attack chain analysis skipped: {e}", "dim")

        # ── 4. Business Logic Analysis ──
        self.log_tool("Business logic analysis", "running")
        try:
            resp = await llm.analyze_security(
                f"""Application context:
Target: {ctx.target}
Technologies: {json.dumps(dict(list(ctx.technologies.items())[:10]), indent=2)}
API endpoints: {ctx.endpoints[:20]}
Parameters: {ctx.parameters[:30]}
Interesting paths: {[m for m in ctx.misconfigs if m.get('type') == 'interesting_path'][:10]}""",
                "Based on the application context, identify potential BUSINESS LOGIC vulnerabilities:\n"
                "1. Authentication bypasses (registration, password reset, MFA)\n"
                "2. Authorization issues (IDOR, privilege escalation, role-based)\n"
                "3. Rate limiting gaps (brute force, abuse scenarios)\n"
                "4. Payment/transaction logic flaws\n"
                "5. Race conditions in critical operations\n"
                "6. API abuse scenarios\n"
                "Be specific about WHERE and HOW to test each one.",
            )
            ctx.ai_observations.append({"phase": "analyze_business_logic", "analysis": resp})
            self.log_tool("Business logic analysis", "done")
        except Exception as e:
            self.log(f"Business logic analysis skipped: {e}", "dim")

        # ── 5. Prioritized Summary ──
        self.log_tool("Final prioritization", "running")
        try:
            resp = await llm.query(
                f"""Create a prioritized action plan based on ALL findings.

Summary:
{ctx.summary()}

Valid vulnerabilities: {json.dumps([v for v in ctx.vulnerabilities if v.get('ai_valid', True)][:20], indent=2)}
Attack chains: {json.dumps(ctx.attack_chains[:5], indent=2)}

Create a prioritized list of what to report and what to investigate further.
Respond with JSON:
{{
    "report_immediately": [
        {{"finding": "...", "severity": "...", "estimated_bounty": "$$-$$$$", "confidence": "high|medium"}}
    ],
    "investigate_further": [
        {{"finding": "...", "next_step": "...", "potential_severity": "..."}}
    ],
    "not_worth_reporting": [
        {{"finding": "...", "reason": "..."}}
    ]
}}""",
                json_mode=True,
            )
            priority_data = json.loads(resp)
            ctx.ai_observations.append({"phase": "prioritization", "data": priority_data})
            self.log_tool("Final prioritization", "done")

            # Display priority findings
            if priority_data.get("report_immediately"):
                self.log(f"\n[bold green]🎯 REPORT IMMEDIATELY:[/]")
                for item in priority_data["report_immediately"]:
                    self.log(f"  [green]• {item.get('finding', '')} "
                            f"[{item.get('severity', '').upper()}] "
                            f"~{item.get('estimated_bounty', '?')}[/]")

        except Exception as e:
            self.log(f"Prioritization skipped: {e}", "dim")

        runner.save_json("analyze/final_analysis.json", {
            "vulnerabilities": ctx.vulnerabilities,
            "attack_chains": ctx.attack_chains,
            "ai_observations": ctx.ai_observations,
        })

        return ctx

    def _deduplicate(self, vulns: list) -> list:
        """Remove duplicate vulnerability findings."""
        seen = set()
        unique = []
        for v in vulns:
            # Create dedup key from name + host + param
            key = (
                v.get("name", ""),
                v.get("host", ""),
                v.get("param", ""),
                v.get("template", ""),
            )
            if key not in seen:
                seen.add(key)
                unique.append(v)
        return unique
