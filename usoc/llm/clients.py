"""OpenAI + Anthropic REST clients and a multi-AI coordinator. Keys come ONLY from the environment."""
from __future__ import annotations

import asyncio
import os

import httpx


class OpenAIClient:
    name = "openai"

    def __init__(self, transport=None):
        self.key = os.environ.get("OPENAI_API_KEY")
        self.model = os.environ.get("USOC_OPENAI_MODEL", "gpt-4o")
        self.http = httpx.AsyncClient(transport=transport, timeout=60)

    async def ask(self, prompt: str, system: str = "") -> str:
        if not self.key:
            raise RuntimeError("OPENAI_API_KEY not set")
        msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
        r = await self.http.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {self.key}"},
            json={"model": self.model, "messages": msgs},
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


class AnthropicClient:
    name = "claude"

    def __init__(self, transport=None):
        self.key = os.environ.get("ANTHROPIC_API_KEY")
        self.model = os.environ.get("USOC_ANTHROPIC_MODEL", "claude-sonnet-5-5")
        self.http = httpx.AsyncClient(transport=transport, timeout=60)

    async def ask(self, prompt: str, system: str = "") -> str:
        if not self.key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        body = {"model": self.model, "max_tokens": 1024, "messages": [{"role": "user", "content": prompt}]}
        if system:
            body["system"] = system
        r = await self.http.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": self.key, "anthropic-version": "2023-06-01"},
            json=body,
        )
        r.raise_for_status()
        return "".join(b["text"] for b in r.json()["content"] if b.get("type") == "text")


class Coordinator:
    """Fan-out to every configured model, share memory, write answers back to memory."""

    def __init__(self, clients, memory):
        self.clients, self.memory = clients, memory

    async def ask_all(self, prompt: str) -> dict:
        ctx = self.memory.as_context(prompt)
        system = "Shared project memory:\n" + ctx if ctx else ""
        res = await asyncio.gather(*(c.ask(prompt, system) for c in self.clients), return_exceptions=True)
        out = {}
        for c, r in zip(self.clients, res):
            out[c.name] = {"error": str(r)} if isinstance(r, Exception) else {"answer": r}
            if not isinstance(r, Exception):
                self.memory.add(c.name, f"Q: {prompt[:200]} | A: {r[:500]}", ["qa"])
        return out
