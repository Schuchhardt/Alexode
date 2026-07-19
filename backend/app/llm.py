"""
LLM interaction layer using the Anthropic SDK.

Supports:
- Configurable model (ANTHROPIC_MODEL env var)
- Persistent conversation history per session
- MCP tool-servers declared in mcp_config.json (passed as `mcp_servers` to the
  Messages API — the API handles all tool-call orchestration automatically)
"""

import json
import logging
import time
from typing import Optional

import anthropic

from .config import settings
from .session import session_store

logger = logging.getLogger(__name__)


def _build_mcp_servers_param(mcp_servers: list[dict]) -> list[dict]:
    """
    Convert the JSON-loaded server defs to the shape expected by the SDK:
    each dict must have at least `type` and either `url` (for remote/SSE) or
    `command` (for stdio).  Extra keys are passed through transparently.
    """
    return mcp_servers  # already in the right shape per spec


def chat(
    session_id: str,
    user_text: str,
    mcp_servers: Optional[list[dict]] = None,
) -> tuple[str, list[str]]:
    """
    Send user_text to the LLM with the full conversation history for session_id.

    Returns:
        (assistant_text, tools_called)
        - assistant_text: the final text reply
        - tools_called: names of MCP tools that were invoked (may be empty)
    """
    client = anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY)

    # Append the new user message to the session history
    session_store.append_message(session_id, "user", user_text)
    messages = session_store.get_messages(session_id)

    tools_called: list[str] = []
    t0 = time.perf_counter()

    kwargs: dict = dict(
        model=settings.ANTHROPIC_MODEL,
        max_tokens=1024,
        system=settings.SYSTEM_PROMPT,
        messages=messages,
    )

    if mcp_servers:
        kwargs["mcp_servers"] = _build_mcp_servers_param(mcp_servers)

    try:
        response = client.messages.create(**kwargs)
    except anthropic.APIError as exc:
        logger.error("Anthropic API error: %s", exc)
        raise

    elapsed = (time.perf_counter() - t0) * 1000

    # Extract assistant text and any tool-use blocks
    assistant_text_parts: list[str] = []
    for block in response.content:
        if block.type == "text":
            assistant_text_parts.append(block.text)
        elif block.type == "tool_use":
            tools_called.append(block.name)
        elif block.type == "tool_result":
            pass  # handled internally by the API when using mcp_servers

    assistant_text = " ".join(assistant_text_parts).strip()

    logger.info(
        "LLM | %.0fms | tools=%s | reply=%r",
        elapsed,
        json.dumps(tools_called),
        assistant_text[:120],
    )

    # Persist assistant reply in session history
    if assistant_text:
        session_store.append_message(session_id, "assistant", assistant_text)

    return assistant_text, tools_called
