"""
ReconMind — LLM Backend Manager
Swappable backends: Ollama (free) | Anthropic (paid) | Groq (free tier)
Auto-fallback if primary fails.
"""

import json
import os
from abc import ABC, abstractmethod
from typing import Optional

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential


class LLMBackend(ABC):
    """Base class for all LLM backends."""

    @abstractmethod
    async def query(self, prompt: str, system: str = "", json_mode: bool = False) -> str:
        pass

    @abstractmethod
    def is_available(self) -> bool:
        pass


class OllamaBackend(LLMBackend):
    """Free, local LLM via Ollama."""

    def __init__(self, config: dict):
        self.base_url = config.get("base_url", "http://localhost:11434")
        self.model = config.get("model", "llama3.1:8b")
        self.timeout = config.get("timeout", 120)

    def is_available(self) -> bool:
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    @retry(stop=stop_after_attempt(2), wait=wait_exponential(min=2, max=10))
    async def query(self, prompt: str, system: str = "", json_mode: bool = False) -> str:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system or self._default_system(),
            "stream": False,
            "options": {
                "temperature": 0.3,
                "num_predict": 4096,
            },
        }
        if json_mode:
            payload["format"] = "json"

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(f"{self.base_url}/api/generate", json=payload)
            resp.raise_for_status()
            return resp.json()["response"]

    def _default_system(self) -> str:
        return SECURITY_SYSTEM_PROMPT


class AnthropicBackend(LLMBackend):
    """Paid Anthropic Claude API."""

    def __init__(self, config: dict):
        self.api_key = config.get("api_key", "") or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = config.get("model", "claude-sonnet-4-20250514")
        self.max_tokens = config.get("max_tokens", 4096)
        self.timeout = config.get("timeout", 60)

    def is_available(self) -> bool:
        return bool(self.api_key)

    @retry(stop=stop_after_attempt(2), wait=wait_exponential(min=2, max=10))
    async def query(self, prompt: str, system: str = "", json_mode: bool = False) -> str:
        headers = {
            "x-api-key": self.api_key,
            "content-type": "application/json",
            "anthropic-version": "2023-06-01",
        }

        user_prompt = prompt
        if json_mode:
            user_prompt += "\n\nRespond ONLY with valid JSON. No markdown, no backticks, no preamble."

        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system or SECURITY_SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": user_prompt}],
        }

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            return data["content"][0]["text"]


class GroqBackend(LLMBackend):
    """Free-tier Groq API (fast Llama/Mistral inference)."""

    def __init__(self, config: dict):
        self.api_key = config.get("api_key", "") or os.getenv("GROQ_API_KEY", "")
        self.model = config.get("model", "llama-3.1-70b-versatile")
        self.timeout = config.get("timeout", 30)

    def is_available(self) -> bool:
        return bool(self.api_key)

    @retry(stop=stop_after_attempt(2), wait=wait_exponential(min=2, max=10))
    async def query(self, prompt: str, system: str = "", json_mode: bool = False) -> str:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        messages = []
        if system or SECURITY_SYSTEM_PROMPT:
            messages.append({"role": "system", "content": system or SECURITY_SYSTEM_PROMPT})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.3,
            "max_tokens": 4096,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]


class LLMManager:
    """
    Manages multiple LLM backends with automatic fallback.
    Priority: user-selected → ollama → groq → anthropic
    """

    def __init__(self, config: dict):
        self.backends = {}
        self.default = config.get("default", "ollama")

        # Initialize all enabled backends
        if config.get("ollama", {}).get("enabled", True):
            self.backends["ollama"] = OllamaBackend(config["ollama"])
        if config.get("anthropic", {}).get("enabled", False):
            self.backends["anthropic"] = AnthropicBackend(config["anthropic"])
        if config.get("groq", {}).get("enabled", False):
            self.backends["groq"] = GroqBackend(config["groq"])

    def get_backend(self, preferred: Optional[str] = None) -> LLMBackend:
        """Get the best available backend with fallback chain."""
        # Try preferred first
        name = preferred or self.default
        if name in self.backends and self.backends[name].is_available():
            return self.backends[name]

        # Fallback chain
        fallback_order = ["ollama", "groq", "anthropic"]
        for backend_name in fallback_order:
            if backend_name in self.backends and self.backends[backend_name].is_available():
                return self.backends[backend_name]

        raise RuntimeError(
            "No LLM backend available. Either:\n"
            "  1. Start Ollama locally: ollama serve\n"
            "  2. Add Groq API key (free): console.groq.com\n"
            "  3. Add Anthropic API key: console.anthropic.com"
        )

    async def query(
        self,
        prompt: str,
        system: str = "",
        json_mode: bool = False,
        preferred: Optional[str] = None,
    ) -> str:
        """Query the best available LLM with auto-fallback on failure."""
        errors = []
        tried = set()

        # Try preferred/default first
        name = preferred or self.default
        if name in self.backends:
            try:
                backend = self.backends[name]
                if backend.is_available():
                    return await backend.query(prompt, system, json_mode)
            except Exception as e:
                errors.append(f"{name}: {e}")
            tried.add(name)

        # Fallback through remaining backends
        for backend_name, backend in self.backends.items():
            if backend_name in tried:
                continue
            try:
                if backend.is_available():
                    return await backend.query(prompt, system, json_mode)
            except Exception as e:
                errors.append(f"{backend_name}: {e}")

        raise RuntimeError(f"All LLM backends failed:\n" + "\n".join(errors))

    async def analyze_security(self, data: str, task: str) -> str:
        """Specialized security analysis query with expert system prompt."""
        prompt = f"""## Task
{task}

## Data to Analyze
{data}

## Instructions
Analyze this data as a senior penetration tester would. Be specific about:
1. What vulnerabilities or misconfigurations you see
2. How they could be exploited (attack chain)
3. Severity assessment (Critical/High/Medium/Low/Info)
4. Recommended next steps for deeper testing
"""
        return await self.query(prompt, system=SECURITY_SYSTEM_PROMPT)

    async def decide_next_action(self, context: str) -> dict:
        """Let LLM decide the next hunting action based on current findings."""
        prompt = f"""Based on the current reconnaissance data, decide the optimal next action.

## Current Context
{context}

Respond with JSON:
{{
    "action": "<next_action_name>",
    "targets": ["<specific targets to act on>"],
    "reasoning": "<why this is the best next move>",
    "priority": "critical|high|medium|low",
    "parameters": {{}}
}}
"""
        resp = await self.query(prompt, system=SECURITY_SYSTEM_PROMPT, json_mode=True)
        try:
            return json.loads(resp)
        except json.JSONDecodeError:
            # Try to extract JSON from response
            import re
            match = re.search(r'\{.*\}', resp, re.DOTALL)
            if match:
                return json.loads(match.group())
            return {"action": "continue", "targets": [], "reasoning": "Parse error", "priority": "medium"}


# ═══════════════════════════════════════════════════════
# SECURITY EXPERT SYSTEM PROMPT
# This is what makes the agent think like a senior hunter
# ═══════════════════════════════════════════════════════
SECURITY_SYSTEM_PROMPT = """You are an elite bug bounty hunter and senior penetration tester with 15+ years of experience.
You have found thousands of vulnerabilities across web apps, APIs, mobile backends, and cloud infrastructure.

Your hunting methodology:
- You think in ATTACK CHAINS, not individual bugs. An open redirect alone is low severity,
  but open redirect → OAuth token theft → account takeover is critical.
- You prioritize by IMPACT and EXPLOITABILITY, not just CVSS scores.
- You always check for business logic flaws that automated tools miss.
- You know that the juiciest bugs hide in:
  * Authentication/authorization boundaries
  * State management (race conditions, TOCTOU)
  * Input that crosses trust boundaries (file uploads, webhooks, callbacks)
  * Forgotten/legacy endpoints and parameters
  * API versioning gaps (v1 vs v2 inconsistencies)
  * Mobile API endpoints with weaker validation
  * GraphQL introspection and batching attacks
  * WebSocket message manipulation
  * Cache poisoning and desync attacks
  * SSO/OAuth implementation flaws

Your analysis approach:
1. Map the attack surface thoroughly before testing
2. Identify technology stack to select targeted payloads
3. Look for patterns that indicate deeper issues
4. Chain low-severity findings into high-impact exploits
5. Validate findings with safe, non-destructive PoCs
6. Document everything with reproducible steps

You NEVER:
- Perform destructive actions (DELETE data, DOS, etc.)
- Access data beyond what's needed for PoC
- Test outside the defined scope
- Exfiltrate real user data

Respond concisely. Be specific. Think like an attacker, report like a professional."""
