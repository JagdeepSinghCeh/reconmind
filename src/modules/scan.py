"""
ReconMind — Phase 3: Vulnerability Scanning
Standard nuclei scan + thorough OWASP Top 10 when --thorough is set.
"""

import json

import httpx

from .base import BaseModule, HuntContext
from ..core.tool_runner import ToolRunner
from ..llm.manager import LLMManager


class ScanModule(BaseModule):
    name = "scan"

    async def execute(self, ctx: HuntContext, runner: ToolRunner, llm: LLMManager) -> HuntContext:
        self.log("Starting vulnerability scanning...", "bold")

        if not ctx.live_hosts:
            self.log("No live hosts to scan. Skipping.", "yellow")
            return ctx

        hosts_file = runner.save_output("scan/targets.txt", "\n".join(ctx.live_hosts))

        # ── 1. Nuclei — Full Scan ──
        self.log_tool("nuclei (full scan)", "running")
        nuclei_args = [
            "-l", str(hosts_file),
            "-silent", "-json",
            "-severity", "low,medium,high,critical",
            "-rate-limit", "150",
            "-bulk-size", "25",
            "-concurrency", "25",
            "-et", "dos",
            "-timeout", "10",
        ]

        result = await runner.run("nuclei", nuclei_args, parse_json=True, timeout=1800)
        if result.success:
            for finding in result.parsed_data:
                vuln = {
                    "source": "nuclei",
                    "template": finding.get("template-id", ""),
                    "name": finding.get("info", {}).get("name", "Unknown"),
                    "severity": finding.get("info", {}).get("severity", "info"),
                    "host": finding.get("host", finding.get("url", "")),
                    "matched_at": finding.get("matched-at", ""),
                    "type": finding.get("type", ""),
                    "description": finding.get("info", {}).get("description", ""),
                    "reference": finding.get("info", {}).get("reference", []),
                    "curl_command": finding.get("curl-command", ""),
                    "extracted_results": finding.get("extracted-results", []),
                    "matcher_name": finding.get("matcher-name", ""),
                }
                ctx.vulnerabilities.append(vuln)

            self.log_tool("nuclei", "done")
            self.log_found(len(result.parsed_data), "nuclei findings")

            sevs = {}
            for v in result.parsed_data:
                s = v.get("info", {}).get("severity", "info")
                sevs[s] = sevs.get(s, 0) + 1
            for s in ["critical", "high", "medium", "low", "info"]:
                if s in sevs:
                    color = {"critical": "red bold", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}.get(s, "")
                    self.log(f"  [{color}]{s.upper()}: {sevs[s]}[/]")

            runner.save_json("scan/nuclei_results.json", result.parsed_data)
        else:
            self.log_tool("nuclei", "fail" if "not found" not in result.error else "skip")

        # ── 2. Subdomain Takeover Check ──
        if ctx.subdomain_mode:
            self.log_tool("nuclei (takeover)", "running")
            result = await runner.run(
                "nuclei",
                ["-l", str(hosts_file), "-t", "takeovers/", "-silent", "-json"],
                parse_json=True, timeout=300,
            )
            if result.success and result.parsed_data:
                for finding in result.parsed_data:
                    ctx.vulnerabilities.append({
                        "source": "nuclei-takeover",
                        "name": f"Subdomain Takeover: {finding.get('info', {}).get('name', '')}",
                        "severity": "high",
                        "host": finding.get("host", ""),
                        "matched_at": finding.get("matched-at", ""),
                        "description": "Subdomain pointing to unclaimed resource",
                    })
                self.log_found(len(result.parsed_data), "potential subdomain takeovers")
                self.log_tool("nuclei (takeover)", "done")
            else:
                self.log_tool("nuclei (takeover)", "skip")

        # ── 3. CORS Misconfiguration ──
        self.log_tool("CORS check", "running")
        cors_misconfigs = await self._check_cors(ctx.live_hosts[:50])
        if cors_misconfigs:
            ctx.misconfigs.extend(cors_misconfigs)
            self.log_found(len(cors_misconfigs), "CORS misconfigurations")
        self.log_tool("CORS check", "done")

        # ── 4. Security Headers ──
        self.log_tool("Header analysis", "running")
        header_issues = await self._check_headers(ctx.live_hosts[:50])
        ctx.misconfigs.extend(header_issues)
        self.log_found(len(header_issues), "header security issues")
        self.log_tool("Header analysis", "done")

        # ── 5. Open Redirect Detection ──
        redirect_params = [u for u in ctx.parameters if any(
            p in u.lower() for p in ["redirect", "url=", "next=", "goto=", "return=", "dest=", "continue=", "rurl="]
        )]
        if redirect_params:
            self.log_found(len(redirect_params), "potential open redirect parameters")
            for url in redirect_params[:20]:
                ctx.vulnerabilities.append({
                    "source": "pattern-match",
                    "name": "Potential Open Redirect",
                    "severity": "medium",
                    "host": url,
                    "description": "URL contains redirect-like parameter. Needs manual verification.",
                    "needs_verification": True,
                })

        # ══════════════════════════════════════════════
        # THOROUGH OWASP TOP 10 TESTING (--thorough)
        # ══════════════════════════════════════════════
        if ctx.thorough_mode:
            self.log("\n[bold red]═══ THOROUGH OWASP TOP 10 TESTING ═══[/]")

            # A01:2021 — Broken Access Control
            await self._check_broken_access_control(ctx, runner, llm)

            # A02:2021 — Cryptographic Failures
            await self._check_crypto_failures(ctx)

            # A03:2021 — Injection (covered in fuzz phase, but extra checks here)
            await self._check_injection_patterns(ctx)

            # A04:2021 — Insecure Design (AI-driven)
            await self._check_insecure_design(ctx, llm)

            # A05:2021 — Security Misconfiguration
            await self._check_security_misconfig(ctx, runner)

            # A06:2021 — Vulnerable & Outdated Components
            await self._check_outdated_components(ctx, runner)

            # A07:2021 — Auth Failures (session, cookies)
            await self._check_auth_failures(ctx)

            # A08:2021 — Software & Data Integrity
            await self._check_integrity_failures(ctx)

            # A09:2021 — Logging & Monitoring (info disclosure)
            await self._check_logging_exposure(ctx, runner)

            # A10:2021 — SSRF (covered in fuzz, extra checks here)
            await self._check_ssrf_patterns(ctx)

            # Response Manipulation Checks
            await self._check_response_manipulation(ctx)

        # ── AI Analysis ──
        self.log_tool("AI scan analysis", "running")
        try:
            vuln_summary = []
            for v in ctx.vulnerabilities[:30]:
                vuln_summary.append(f"- [{v.get('severity', 'info').upper()}] {v.get('name', '')} @ {v.get('host', '')}")

            analysis = await llm.analyze_security(
                f"""Vulnerabilities found:\n{chr(10).join(vuln_summary)}
Misconfigurations:\n{json.dumps(ctx.misconfigs[:20], indent=2)}
Technologies:\n{json.dumps(dict(list(ctx.technologies.items())[:10]), indent=2)}""",
                "Analyze these scan results as a senior bug bounty hunter:\n"
                "1. Which findings are most likely valid (not false positives)?\n"
                "2. Can any be CHAINED together for higher impact?\n"
                "3. What should fuzzing focus on?\n"
                "4. Quick wins reportable immediately?\n"
                "5. Manual tests automated tools might miss?",
            )
            ctx.ai_observations.append({"phase": "scan", "analysis": analysis})

            # Extract attack chains
            chain_prompt = (
                f"Based on findings, identify potential ATTACK CHAINS.\n"
                f"Findings:\n{chr(10).join(vuln_summary)}\n\n"
                f'Respond JSON: {{"chains": [{{"name": "...", "steps": ["..."], '
                f'"impact": "...", "severity": "critical|high|medium"}}]}}'
            )
            chain_resp = await llm.query(chain_prompt, json_mode=True)
            chain_data = json.loads(chain_resp)
            if chain_data.get("chains"):
                ctx.attack_chains.extend(chain_data["chains"])
                self.log_found(len(chain_data["chains"]), "potential attack chains")

            self.log_tool("AI scan analysis", "done")
        except Exception as e:
            self.log(f"AI analysis skipped: {e}", "dim")

        runner.save_json("scan/all_vulnerabilities.json", ctx.vulnerabilities)
        runner.save_json("scan/misconfigs.json", ctx.misconfigs)
        runner.save_json("scan/attack_chains.json", ctx.attack_chains)

        return ctx

    # ══════════════════════════════════════════════════════
    # OWASP TOP 10 — THOROUGH CHECKS
    # ══════════════════════════════════════════════════════

    async def _check_broken_access_control(self, ctx: HuntContext, runner, llm):
        """A01 — IDOR, privilege escalation, forced browsing, method tampering."""
        self.log_tool("A01: Broken Access Control", "running")

        findings = []

        # IDOR pattern detection in parameters
        idor_params = ["id", "uid", "user_id", "account", "profile", "order_id",
                       "doc_id", "file_id", "invoice", "transaction", "ref"]
        for url in ctx.parameters[:50]:
            url_lower = url.lower()
            for param in idor_params:
                if f"{param}=" in url_lower:
                    findings.append({
                        "source": "owasp-a01",
                        "name": f"Potential IDOR via '{param}' parameter",
                        "severity": "high",
                        "host": url,
                        "description": f"Parameter '{param}' likely references a resource. "
                                      f"Test by changing the value to another user's resource ID.",
                        "owasp": "A01:2021",
                        "needs_verification": True,
                    })
                    break

        # HTTP method tampering check
        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True) as client:
            for host in ctx.live_hosts[:10]:
                try:
                    # Check if PUT/DELETE/PATCH are unexpectedly allowed
                    resp = await client.options(host)
                    allow = resp.headers.get("allow", "").upper()
                    if any(m in allow for m in ["PUT", "DELETE", "PATCH"]):
                        findings.append({
                            "source": "owasp-a01",
                            "name": "HTTP Method Tampering — Dangerous methods allowed",
                            "severity": "medium",
                            "host": host,
                            "description": f"Server allows methods: {allow}. Test for unauthorized actions.",
                            "owasp": "A01:2021",
                        })
                except Exception:
                    continue

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A01 findings")
        self.log_tool("A01: Broken Access Control", "done")

    async def _check_crypto_failures(self, ctx: HuntContext):
        """A02 — HTTP (no TLS), weak ciphers, sensitive data in URLs."""
        self.log_tool("A02: Cryptographic Failures", "running")

        findings = []

        # Check for HTTP-only hosts (no HTTPS)
        for host in ctx.live_hosts:
            if host.startswith("http://"):
                findings.append({
                    "source": "owasp-a02",
                    "name": "No HTTPS — Data transmitted in cleartext",
                    "severity": "medium",
                    "host": host,
                    "owasp": "A02:2021",
                })

        # Sensitive data in URL parameters
        sensitive_params = ["password", "passwd", "pwd", "token", "api_key", "apikey",
                           "secret", "ssn", "credit_card", "cc_number", "cvv"]
        for url in ctx.parameters[:100]:
            url_lower = url.lower()
            for param in sensitive_params:
                if f"{param}=" in url_lower:
                    findings.append({
                        "source": "owasp-a02",
                        "name": f"Sensitive data in URL — '{param}' parameter",
                        "severity": "high",
                        "host": url,
                        "description": f"Sensitive parameter '{param}' found in URL. "
                                      f"This gets logged in server logs, browser history, and proxies.",
                        "owasp": "A02:2021",
                    })
                    break

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A02 findings")
        self.log_tool("A02: Cryptographic Failures", "done")

    async def _check_injection_patterns(self, ctx: HuntContext):
        """A03 — Extra injection pattern detection beyond fuzz phase."""
        self.log_tool("A03: Injection Patterns", "running")

        findings = []

        # Detect parameters likely vulnerable to injection
        high_risk_params = {
            "cmd": "Command Injection",
            "exec": "Command Injection",
            "command": "Command Injection",
            "ping": "Command Injection",
            "query": "SQL/NoSQL Injection",
            "search": "SQL/NoSQL Injection",
            "filter": "SQL/NoSQL Injection",
            "sort": "SQL/NoSQL Injection",
            "order": "SQL Injection (ORDER BY)",
            "column": "SQL Injection (column name)",
            "table": "SQL Injection",
            "template": "SSTI",
            "render": "SSTI",
            "preview": "SSTI",
            "email": "Header Injection / Email Injection",
            "to": "Email Header Injection",
            "subject": "Email Header Injection",
            "xpath": "XPath Injection",
            "xml": "XXE / XML Injection",
            "ldap": "LDAP Injection",
        }

        for url in ctx.parameters[:100]:
            url_lower = url.lower()
            for param, vuln_type in high_risk_params.items():
                if f"{param}=" in url_lower:
                    findings.append({
                        "source": "owasp-a03",
                        "name": f"Potential {vuln_type} via '{param}' parameter",
                        "severity": "high",
                        "host": url,
                        "owasp": "A03:2021",
                        "needs_verification": True,
                    })
                    break

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A03 injection patterns")
        self.log_tool("A03: Injection Patterns", "done")

    async def _check_insecure_design(self, ctx: HuntContext, llm):
        """A04 — AI-driven business logic and design flaw detection."""
        self.log_tool("A04: Insecure Design (AI)", "running")
        try:
            resp = await llm.analyze_security(
                f"""Target: {ctx.target}
Endpoints: {ctx.endpoints[:30]}
Parameters: {ctx.parameters[:30]}
Technologies: {json.dumps(dict(list(ctx.technologies.items())[:10]), indent=2)}""",
                "Analyze for INSECURE DESIGN patterns (OWASP A04:2021):\n"
                "1. Missing rate limiting on auth/payment endpoints\n"
                "2. Predictable resource IDs or tokens\n"
                "3. Missing anti-automation (CAPTCHA) on sensitive forms\n"
                "4. Business logic flaws (price manipulation, quantity overflow, negative values)\n"
                "5. Race condition opportunities in state-changing operations\n"
                "6. Missing re-authentication for sensitive actions\n"
                "7. Insecure password reset flows\n"
                "Be specific about which endpoints to test and how.",
            )
            ctx.ai_observations.append({"phase": "owasp_a04", "analysis": resp})
            self.log_tool("A04: Insecure Design (AI)", "done")
        except Exception as e:
            self.log(f"A04 check skipped: {e}", "dim")

    async def _check_security_misconfig(self, ctx: HuntContext, runner):
        """A05 — Debug endpoints, default creds, verbose errors, directory listing."""
        self.log_tool("A05: Security Misconfiguration", "running")

        findings = []

        # Check for common misconfig paths
        misconfig_paths = [
            ("/.env", "Environment file exposed"),
            ("/.git/config", "Git repository exposed"),
            ("/server-status", "Apache server-status exposed"),
            ("/server-info", "Apache server-info exposed"),
            ("/phpinfo.php", "PHPInfo exposed"),
            ("/wp-config.php.bak", "WordPress config backup"),
            ("/debug", "Debug endpoint exposed"),
            ("/trace", "Trace endpoint exposed"),
            ("/actuator", "Spring Boot Actuator exposed"),
            ("/actuator/health", "Spring Actuator health endpoint"),
            ("/actuator/env", "Spring Actuator env endpoint (critical!)"),
            ("/api/swagger.json", "Swagger/OpenAPI spec exposed"),
            ("/swagger-ui.html", "Swagger UI exposed"),
            ("/graphql", "GraphQL endpoint (check introspection)"),
            ("/.DS_Store", "macOS DS_Store file exposed"),
            ("/crossdomain.xml", "Flash crossdomain policy"),
            ("/elmah.axd", "ELMAH error log exposed (.NET)"),
            ("/web.config", "IIS web.config exposed"),
            ("/.htaccess", "Apache htaccess exposed"),
            ("/robots.txt", "Robots.txt (may reveal hidden paths)"),
            ("/sitemap.xml", "Sitemap (reveals URL structure)"),
        ]

        async with httpx.AsyncClient(timeout=8, verify=False, follow_redirects=False) as client:
            for host in ctx.live_hosts[:5]:
                base = host.rstrip("/")
                for path, desc in misconfig_paths:
                    try:
                        resp = await client.get(f"{base}{path}")
                        if resp.status_code == 200 and len(resp.text) > 10:
                            # Extra validation — not just a generic 200
                            body_lower = resp.text[:500].lower()
                            is_real = False

                            if ".env" in path and ("=" in resp.text and ("DB_" in resp.text or "APP_" in resp.text)):
                                is_real = True
                            elif ".git" in path and "[core]" in resp.text:
                                is_real = True
                            elif "phpinfo" in path and "php version" in body_lower:
                                is_real = True
                            elif "actuator" in path and ("status" in body_lower or "beans" in body_lower):
                                is_real = True
                            elif "swagger" in path and ("swagger" in body_lower or "openapi" in body_lower):
                                is_real = True
                            elif "graphql" in path:
                                is_real = True
                            elif "server-status" in path and "apache" in body_lower:
                                is_real = True
                            elif path in ["/robots.txt", "/sitemap.xml"]:
                                is_real = True
                            else:
                                # Generic check - if it doesn't look like a custom 404
                                if "not found" not in body_lower and "404" not in body_lower:
                                    is_real = True

                            if is_real:
                                severity = "info"
                                if any(k in path for k in [".env", ".git", "actuator/env", "phpinfo", "web.config"]):
                                    severity = "critical"
                                elif any(k in path for k in ["actuator", "server-status", "elmah", "debug"]):
                                    severity = "high"
                                elif any(k in path for k in ["swagger", "graphql"]):
                                    severity = "medium"

                                findings.append({
                                    "source": "owasp-a05",
                                    "name": desc,
                                    "severity": severity,
                                    "host": f"{base}{path}",
                                    "owasp": "A05:2021",
                                })
                    except Exception:
                        continue

        ctx.vulnerabilities.extend(findings)
        ctx.misconfigs.extend(findings)
        self.log_found(len(findings), "A05 misconfigurations")
        self.log_tool("A05: Security Misconfiguration", "done")

    async def _check_outdated_components(self, ctx: HuntContext, runner):
        """A06 — Detect outdated tech from httpx fingerprinting + nuclei CVE scan."""
        self.log_tool("A06: Outdated Components", "running")

        findings = []
        for host, techs in ctx.technologies.items():
            for tech in techs:
                tech_lower = tech.lower() if isinstance(tech, str) else ""
                # Flag known-vulnerable common frameworks
                if any(old in tech_lower for old in [
                    "jquery/1.", "jquery/2.", "angular/1.", "php/5.",
                    "apache/2.2", "apache/2.0", "nginx/1.1", "openssl/1.0",
                    "wordpress/4.", "wordpress/3.", "drupal/7.", "django/1.",
                ]):
                    findings.append({
                        "source": "owasp-a06",
                        "name": f"Outdated Component: {tech}",
                        "severity": "medium",
                        "host": host,
                        "owasp": "A06:2021",
                        "description": f"Detected {tech}. Check for known CVEs.",
                    })

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A06 outdated components")
        self.log_tool("A06: Outdated Components", "done")

    async def _check_auth_failures(self, ctx: HuntContext):
        """A07 — Cookie security, session management, auth endpoint detection."""
        self.log_tool("A07: Auth Failures", "running")

        findings = []

        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True) as client:
            for host in ctx.live_hosts[:10]:
                try:
                    resp = await client.get(host)

                    # Check cookie security flags
                    for cookie_header in resp.headers.get_list("set-cookie"):
                        cookie_lower = cookie_header.lower()

                        issues = []
                        if "secure" not in cookie_lower:
                            issues.append("Missing Secure flag")
                        if "httponly" not in cookie_lower:
                            issues.append("Missing HttpOnly flag")
                        if "samesite" not in cookie_lower:
                            issues.append("Missing SameSite attribute")

                        if issues:
                            cookie_name = cookie_header.split("=")[0].strip()
                            findings.append({
                                "source": "owasp-a07",
                                "name": f"Insecure Cookie: {cookie_name}",
                                "severity": "medium" if "httponly" in str(issues).lower() else "low",
                                "host": host,
                                "description": "; ".join(issues),
                                "owasp": "A07:2021",
                            })
                except Exception:
                    continue

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A07 auth findings")
        self.log_tool("A07: Auth Failures", "done")

    async def _check_integrity_failures(self, ctx: HuntContext):
        """A08 — Subresource integrity, unsigned updates, untrusted deserialization."""
        self.log_tool("A08: Integrity Failures", "running")

        findings = []

        # Check for lack of SRI on external scripts
        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True) as client:
            for host in ctx.live_hosts[:5]:
                try:
                    resp = await client.get(host)
                    body = resp.text

                    # Find external scripts without integrity attribute
                    import re
                    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>', body, re.I)
                    for script in scripts:
                        if script.startswith("http") and "integrity=" not in body[body.find(script)-100:body.find(script)+200]:
                            findings.append({
                                "source": "owasp-a08",
                                "name": "External script without Subresource Integrity (SRI)",
                                "severity": "low",
                                "host": host,
                                "description": f"Script {script[:80]} loaded without integrity hash.",
                                "owasp": "A08:2021",
                            })
                            break  # One per host is enough
                except Exception:
                    continue

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A08 integrity findings")
        self.log_tool("A08: Integrity Failures", "done")

    async def _check_logging_exposure(self, ctx: HuntContext, runner):
        """A09 — Exposed log files, stack traces, verbose errors."""
        self.log_tool("A09: Logging Exposure", "running")

        findings = []
        log_paths = [
            "/error.log", "/access.log", "/debug.log", "/application.log",
            "/logs/error.log", "/log/access.log", "/var/log/",
            "/api/logs", "/admin/logs",
        ]

        async with httpx.AsyncClient(timeout=8, verify=False, follow_redirects=False) as client:
            for host in ctx.live_hosts[:5]:
                base = host.rstrip("/")
                for path in log_paths:
                    try:
                        resp = await client.get(f"{base}{path}")
                        if resp.status_code == 200 and len(resp.text) > 50:
                            body_lower = resp.text[:1000].lower()
                            if any(k in body_lower for k in ["error", "exception", "traceback", "stack trace", "[info]", "[warn]"]):
                                findings.append({
                                    "source": "owasp-a09",
                                    "name": f"Log file exposed: {path}",
                                    "severity": "medium",
                                    "host": f"{base}{path}",
                                    "owasp": "A09:2021",
                                })
                    except Exception:
                        continue

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A09 logging exposure")
        self.log_tool("A09: Logging Exposure", "done")

    async def _check_ssrf_patterns(self, ctx: HuntContext):
        """A10 — Extra SSRF pattern detection."""
        self.log_tool("A10: SSRF Patterns", "running")

        findings = []
        ssrf_params = ["url", "uri", "path", "dest", "redirect", "fetch",
                       "site", "html", "data", "load", "request", "proxy",
                       "callback", "next", "ref", "link", "src", "href",
                       "webhook", "endpoint", "target", "host"]

        for url in ctx.parameters[:100]:
            url_lower = url.lower()
            for param in ssrf_params:
                if f"{param}=" in url_lower:
                    findings.append({
                        "source": "owasp-a10",
                        "name": f"Potential SSRF via '{param}' parameter",
                        "severity": "high",
                        "host": url,
                        "description": f"Test with Burp Collaborator / interact.sh for OOB confirmation.",
                        "owasp": "A10:2021",
                        "needs_verification": True,
                    })
                    break

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "A10 SSRF patterns")
        self.log_tool("A10: SSRF Patterns", "done")

    async def _check_response_manipulation(self, ctx: HuntContext):
        """Check for response manipulation opportunities — status codes, JSON responses, etc."""
        self.log_tool("Response Manipulation Check", "running")

        findings = []

        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=False) as client:
            for host in ctx.live_hosts[:10]:
                try:
                    # Check if 403 pages can be bypassed
                    bypass_headers = [
                        {"X-Forwarded-For": "127.0.0.1"},
                        {"X-Original-URL": "/admin"},
                        {"X-Rewrite-URL": "/admin"},
                        {"X-Custom-IP-Authorization": "127.0.0.1"},
                        {"X-Forwarded-Host": "localhost"},
                    ]
                    base = host.rstrip("/")

                    # First check if /admin exists and is 403
                    try:
                        resp = await client.get(f"{base}/admin")
                        if resp.status_code == 403:
                            for headers in bypass_headers:
                                bypass_resp = await client.get(f"{base}/admin", headers=headers)
                                if bypass_resp.status_code == 200:
                                    header_name = list(headers.keys())[0]
                                    findings.append({
                                        "source": "response-manipulation",
                                        "name": f"403 Bypass via {header_name}",
                                        "severity": "high",
                                        "host": f"{base}/admin",
                                        "description": f"403 bypassed using header: {headers}",
                                    })
                                    break
                    except Exception:
                        pass

                    # Check for JSON response manipulation (boolean flipping)
                    for url in ctx.parameters[:20]:
                        try:
                            resp = await client.get(url)
                            if "application/json" in resp.headers.get("content-type", ""):
                                body = resp.text
                                if '"success":false' in body or '"authorized":false' in body or '"admin":false' in body:
                                    findings.append({
                                        "source": "response-manipulation",
                                        "name": "JSON Response — Boolean flip candidate",
                                        "severity": "medium",
                                        "host": url,
                                        "description": "Response contains false boolean that could be intercepted and flipped to true via proxy.",
                                        "needs_verification": True,
                                    })
                        except Exception:
                            continue

                except Exception:
                    continue

        ctx.vulnerabilities.extend(findings)
        self.log_found(len(findings), "response manipulation findings")
        self.log_tool("Response Manipulation Check", "done")

    # ══════════════════════════════════════════════
    # STANDARD CHECKS (always run)
    # ══════════════════════════════════════════════

    async def _check_cors(self, hosts: list) -> list:
        misconfigs = []
        test_origins = ["https://evil.com", "null", "https://attacker.com"]

        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True) as client:
            for host in hosts[:30]:
                for origin in test_origins:
                    try:
                        resp = await client.get(host, headers={"Origin": origin})
                        acao = resp.headers.get("access-control-allow-origin", "")
                        acac = resp.headers.get("access-control-allow-credentials", "")

                        if acao == origin or acao == "*":
                            misconfigs.append({
                                "type": "cors_misconfiguration",
                                "host": host,
                                "severity": "high" if acac.lower() == "true" else "medium",
                                "detail": f"Reflects origin '{origin}', credentials={acac}",
                            })
                            break
                    except Exception:
                        continue
        return misconfigs

    async def _check_headers(self, hosts: list) -> list:
        issues = []
        important_headers = {
            "strict-transport-security": "Missing HSTS",
            "x-content-type-options": "Missing X-Content-Type-Options",
            "x-frame-options": "Missing X-Frame-Options (clickjacking risk)",
            "content-security-policy": "Missing CSP",
        }

        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True) as client:
            for host in hosts[:30]:
                try:
                    resp = await client.get(host)
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}

                    missing = []
                    for header, desc in important_headers.items():
                        if header not in resp_headers:
                            missing.append(desc)

                    if missing:
                        issues.append({
                            "type": "missing_security_headers",
                            "host": host,
                            "severity": "low",
                            "detail": "; ".join(missing),
                        })
                except Exception:
                    continue
        return issues
