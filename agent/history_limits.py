"""
How much of a coding conversation is sent back to the model on each turn.

The limits follow the model's context window. Small local models need a short history; giving the
same short history to a model with a large window makes it forget files it has just read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from core.usage import CHARS_PER_TOKEN_ESTIMATE, context_window_for

SMALL_WINDOW_TOKENS = 16_384
# Used when nothing is known about the model, such as a self-hosted OpenAI-compatible server
UNKNOWN_WINDOW_TOKENS = 32_768
# The whole history is sent, and paid for, on every turn, so large windows are not filled
MAX_HISTORY_CHARS = 160_000
MAX_TOOL_OUTPUT_CHARS = 20_000
_SMALLEST_CURRENT_WINDOW = {
    "generativelanguage.googleapis.com": 1_000_000,
    "api.anthropic.com": 200_000,
    "api.openai.com": 128_000,
}


@dataclass(frozen=True)
class HistoryLimits:
    recent_messages: int
    history_chars: int
    tool_output_chars: int
    run_tokens: int  # default limit for a whole run, when the user has not set one


SMALL = HistoryLimits(recent_messages=4, history_chars=24_000, tool_output_chars=1_200, run_tokens=500_000)


def history_limits_for(provider: Any) -> HistoryLimits:
    """The limits for a coding task on this provider's current model."""
    window = context_window_for(str(getattr(provider, "model_name", "")), provider)
    if window is None:
        host = urlparse(str(getattr(provider, "base_url", ""))).hostname or ""
        window = _SMALLEST_CURRENT_WINDOW.get(host, UNKNOWN_WINDOW_TOKENS)
    if window <= SMALL_WINDOW_TOKENS:
        return SMALL
    # Half of the window: the rest is for instructions, tool definitions and the reply
    history = min(window * CHARS_PER_TOKEN_ESTIMATE // 2, MAX_HISTORY_CHARS)
    return HistoryLimits(recent_messages=1_000, history_chars=history,
                         tool_output_chars=min(history // 8, MAX_TOOL_OUTPUT_CHARS), run_tokens=1_500_000)
