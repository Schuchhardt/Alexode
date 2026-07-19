"""
FastAPI application — Voice Agent "Cerebro" backend.

Endpoints:
  POST /interact           — audio in → audio out (main pipeline)
  POST /interact/end       — close & clean up a session
  GET  /health             — basic liveness check
"""

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel

from .config import settings
from .llm import chat
from .session import get_session_id, session_store
from .stt import transcriber
from .tts import synthesize

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


# ── Lifespan (startup / shutdown) ─────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Start the session reaper background task
    reaper_task = asyncio.create_task(session_store.reaper_loop())
    logger.info(
        "Voice Agent backend started | model=%s whisper=%s tts=%s",
        settings.ANTHROPIC_MODEL,
        settings.WHISPER_MODEL,
        settings.TTS_ENGINE,
    )
    yield
    reaper_task.cancel()
    try:
        await reaper_task
    except asyncio.CancelledError:
        pass


app = FastAPI(
    title="Voice Agent — Cerebro",
    description="STT → LLM (Anthropic + MCP tools) → TTS pipeline",
    version="1.0.0",
    lifespan=lifespan,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _load_mcp_servers() -> list[dict]:
    try:
        return settings.load_mcp_servers()
    except ValueError as exc:
        logger.warning("Could not load mcp_config.json: %s", exc)
        return []


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "active_sessions": session_store.active_count(),
        "model": settings.ANTHROPIC_MODEL,
        "tts_engine": settings.TTS_ENGINE,
    }


@app.post("/interact")
async def interact(
    audio: UploadFile = File(..., description="Audio file (wav/ogg, 16kHz mono recommended)"),
    session_id: str = Form(default="", description="Optional session ID for conversation continuity"),
):
    """
    Main pipeline: audio → STT → LLM (+MCP tools) → TTS → audio response.

    Response headers carry debug/telemetry data:
      X-Transcript      — STT output text
      X-Response-Text   — LLM output text
      X-Tools-Called    — JSON array of MCP tool names invoked
      X-Session-Id      — canonical session_id used for this turn
    """
    total_t0 = time.perf_counter()

    # ── Normalise session_id ──────────────────────────────────────────────────
    sid = get_session_id(session_id)

    # ── Read audio ────────────────────────────────────────────────────────────
    audio_bytes = await audio.read()
    if not audio_bytes:
        raise HTTPException(status_code=400, detail="Audio file is empty.")

    # ── STT ───────────────────────────────────────────────────────────────────
    try:
        transcript = transcriber.transcribe(audio_bytes)
    except Exception as exc:
        logger.exception("STT failed")
        raise HTTPException(status_code=500, detail=f"STT error: {exc}") from exc

    if not transcript:
        raise HTTPException(status_code=422, detail="Could not transcribe any speech from audio.")

    # ── LLM + MCP ─────────────────────────────────────────────────────────────
    mcp_servers = _load_mcp_servers()
    try:
        reply_text, tools_called = chat(sid, transcript, mcp_servers=mcp_servers or None)
    except Exception as exc:
        logger.exception("LLM call failed")
        raise HTTPException(status_code=500, detail=f"LLM error: {exc}") from exc

    if not reply_text:
        reply_text = "I'm sorry, I didn't get a response."

    # ── TTS ───────────────────────────────────────────────────────────────────
    try:
        audio_response, media_type = synthesize(reply_text)
    except Exception as exc:
        logger.exception("TTS failed")
        raise HTTPException(status_code=500, detail=f"TTS error: {exc}") from exc

    total_elapsed_ms = (time.perf_counter() - total_t0) * 1000

    logger.info(
        "REQUEST | session=%s | total=%.0fms | transcript=%r | tools=%s",
        sid,
        total_elapsed_ms,
        transcript,
        json.dumps(tools_called),
    )

    return Response(
        content=audio_response,
        media_type=media_type,
        headers={
            "X-Transcript": transcript,
            "X-Response-Text": reply_text,
            "X-Tools-Called": json.dumps(tools_called),
            "X-Session-Id": sid,
        },
    )


class EndSessionRequest(BaseModel):
    session_id: str


@app.post("/interact/end")
async def interact_end(body: EndSessionRequest):
    """Close and clean up the given session context."""
    if not body.session_id:
        raise HTTPException(status_code=400, detail="session_id is required.")
    session_store.end_session(body.session_id)
    return {"status": "closed", "session_id": body.session_id}
