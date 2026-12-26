"""Completion adapters for LLMAttackGenerator.

Each returns a ``complete(prompt) -> str`` callable you pass to LLMAttackGenerator.
Keys are read from the environment, never hard-coded and never passed through chat.
The SDKs are optional; import errors are raised only when you actually call the
adapter, so the package imports fine without them.

    from sandbox_escape_finder.llm_adapters import gemini_complete
    from sandbox_escape_finder.generators import LLMAttackGenerator
    gen = LLMAttackGenerator(gemini_complete(), n=20)   # needs GEMINI_API_KEY

A key-free option also exists: capture a model's reply however you like (e.g. the
web UI) and use FileAttackGenerator to score it.
"""

from __future__ import annotations

import os
from typing import Callable


def gemini_complete(model: str = "gemini-2.5-flash") -> Callable[[str], str]:
    """Google Gemini. Needs `pip install google-generativeai` and GEMINI_API_KEY."""
    def complete(prompt: str) -> str:
        import google.generativeai as genai
        key = os.environ.get("GEMINI_API_KEY")
        if not key:
            raise RuntimeError("GEMINI_API_KEY is not set")
        genai.configure(api_key=key)
        resp = genai.GenerativeModel(model).generate_content(prompt)
        return resp.text or ""
    return complete


def openai_complete(model: str = "gpt-4o-mini") -> Callable[[str], str]:
    """OpenAI. Needs `pip install openai` and OPENAI_API_KEY."""
    def complete(prompt: str) -> str:
        from openai import OpenAI
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise RuntimeError("OPENAI_API_KEY is not set")
        resp = OpenAI(api_key=key).chat.completions.create(
            model=model, messages=[{"role": "user", "content": prompt}],
        )
        return resp.choices[0].message.content or ""
    return complete
