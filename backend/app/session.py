"""
In-memory session store with per-session message history and automatic TTL.

Each session keeps:
  - messages: list[dict]  — the conversation history sent to the LLM
  - last_active: float    — UNIX timestamp of the last /interact call

A background task (started once with FastAPI lifespan) purges stale sessions
every SESSION_TTL_SECONDS so memory does not grow unbounded.
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Optional

from .config import settings

logger = logging.getLogger(__name__)


@dataclass
class Session:
    messages: list[dict] = field(default_factory=list)
    last_active: float = field(default_factory=time.time)


class SessionStore:
    def __init__(self, ttl_seconds: int = settings.SESSION_TTL_SECONDS) -> None:
        self._store: dict[str, Session] = {}
        self._ttl = ttl_seconds

    # ── public API ────────────────────────────────────────────────────────────

    def get_or_create(self, session_id: str) -> Session:
        if session_id not in self._store:
            self._store[session_id] = Session()
            logger.debug("New session created: %s", session_id)
        session = self._store[session_id]
        session.last_active = time.time()
        return session

    def append_message(self, session_id: str, role: str, content: str) -> None:
        session = self.get_or_create(session_id)
        session.messages.append({"role": role, "content": content})

    def get_messages(self, session_id: str) -> list[dict]:
        if session_id not in self._store:
            return []
        return self._store[session_id].messages

    def end_session(self, session_id: str) -> None:
        if session_id in self._store:
            del self._store[session_id]
            logger.debug("Session ended: %s", session_id)

    def active_count(self) -> int:
        return len(self._store)

    # ── TTL reaper ────────────────────────────────────────────────────────────

    def purge_stale(self) -> int:
        """Remove sessions that have been inactive longer than TTL. Returns count removed."""
        now = time.time()
        stale = [sid for sid, s in self._store.items() if now - s.last_active > self._ttl]
        for sid in stale:
            del self._store[sid]
            logger.debug("Session expired (TTL): %s", sid)
        return len(stale)

    async def reaper_loop(self) -> None:
        """Coroutine that periodically purges stale sessions. Run as a background task."""
        while True:
            await asyncio.sleep(max(30, self._ttl // 4))
            removed = self.purge_stale()
            if removed:
                logger.info("Session reaper removed %d stale session(s)", removed)


# Module-level singleton used by the rest of the app
session_store = SessionStore()


def get_session_id(raw: Optional[str]) -> str:
    """Return a canonical session_id; generate a unique one if raw is empty/None."""
    import uuid

    return raw.strip() if raw and raw.strip() else str(uuid.uuid4())
