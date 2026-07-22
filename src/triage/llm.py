"""LLM backend factory.

Isolates the rest of the code from the concrete provider. Today it builds a
local Ollama chat model; swapping to a hosted provider (Anthropic, OpenAI) would
be a change confined to this module.
"""
from __future__ import annotations

from langchain_ollama import ChatOllama

from .config import Config


def build_llm(cfg: Config) -> ChatOllama:
    return ChatOllama(
        model=cfg.ollama_model,
        base_url=cfg.ollama_base_url,
        temperature=cfg.temperature,
        # Keep the whole investigation in context; small enough for local models.
        num_ctx=8192,
    )
