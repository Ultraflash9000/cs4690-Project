"""Thin Ollama client wrapper used by every LLM pass."""
from __future__ import annotations
import json
from typing import Iterable

import requests

from ..config import OLLAMA_HOST, OLLAMA_MODEL


def _url(path: str) -> str:
    return OLLAMA_HOST.rstrip("/") + path


def available() -> bool:
    try:
        r = requests.get(_url("/api/tags"), timeout=3)
        return r.status_code == 200
    except Exception:  # noqa: BLE001
        return False


def have_model(model: str = OLLAMA_MODEL) -> bool:
    try:
        r = requests.get(_url("/api/tags"), timeout=5)
        r.raise_for_status()
        models = [m.get("name", "") for m in r.json().get("models", [])]
        return any(model.split(":")[0] in m for m in models)
    except Exception:  # noqa: BLE001
        return False


def generate(prompt: str, *, system: str = "", model: str | None = None,
             format: str | None = None, temperature: float = 0.2) -> str:
    """Single-shot text generation. Returns the full response string."""
    body = {
        "model": model or OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": temperature},
    }
    if system:
        body["system"] = system
    if format:
        body["format"] = format
    r = requests.post(_url("/api/generate"), json=body, timeout=180)
    r.raise_for_status()
    return r.json().get("response", "").strip()


def chat(messages: list[dict], *, model: str | None = None, temperature: float = 0.2) -> str:
    body = {
        "model": model or OLLAMA_MODEL,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature},
    }
    r = requests.post(_url("/api/chat"), json=body, timeout=180)
    r.raise_for_status()
    return r.json().get("message", {}).get("content", "").strip()


def parse_json(response: str) -> dict | list:
    """Best-effort JSON extraction from an LLM response."""
    s = response.strip()
    if s.startswith("```"):
        # strip fenced block
        s = s.strip("`")
        if s.lower().startswith("json"):
            s = s[4:].lstrip()
        if s.endswith("```"):
            s = s[:-3]
    # find first '{' or '['
    for start_char, end_char in (("[", "]"), ("{", "}")):
        if start_char in s:
            i = s.index(start_char)
            j = s.rfind(end_char)
            if j > i:
                try:
                    return json.loads(s[i:j + 1])
                except json.JSONDecodeError:
                    pass
    return json.loads(s)
