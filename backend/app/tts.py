"""
Text-to-speech layer.

Two engines are supported:
  - piper   : local synthesis (free, private).  Requires the `piper` binary and
               a voice model (.onnx) accessible on disk.
  - elevenlabs: cloud synthesis (higher quality, requires API key).

The engine is selected by the TTS_ENGINE environment variable.
Both functions return raw audio bytes (WAV by default, MP3 for ElevenLabs).
"""

import logging
import subprocess
import tempfile
import time
from pathlib import Path

try:
    import httpx as _httpx  # type: ignore
except ImportError:
    _httpx = None  # type: ignore[assignment]

from .config import settings

logger = logging.getLogger(__name__)


# ── Piper (local) ─────────────────────────────────────────────────────────────

def _synthesize_piper(text: str) -> bytes:
    """
    Run the `piper` CLI to synthesize text and return WAV bytes.

    piper reads text from stdin and writes a WAV file to the path given with
    --output_file.  We use a temp file so no data touches disk permanently.
    """
    with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
        tmp_path = tmp.name

    cmd = [
        settings.PIPER_EXECUTABLE,
        "--model", settings.PIPER_VOICE_MODEL,
        "--output_file", tmp_path,
    ]

    t0 = time.perf_counter()
    try:
        result = subprocess.run(
            cmd,
            input=text.encode("utf-8"),
            capture_output=True,
            check=True,
            timeout=30,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Piper binary not found. Set PIPER_EXECUTABLE or install piper."
        ) from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"Piper failed (exit {exc.returncode}): {exc.stderr.decode()}"
        ) from exc

    elapsed = (time.perf_counter() - t0) * 1000

    wav_path = Path(tmp_path)
    audio_bytes = wav_path.read_bytes()
    wav_path.unlink(missing_ok=True)

    logger.info("TTS[piper] | %.0fms | %d bytes", elapsed, len(audio_bytes))
    return audio_bytes


# ── ElevenLabs (cloud) ────────────────────────────────────────────────────────

def _synthesize_elevenlabs(text: str) -> bytes:
    """
    Call the ElevenLabs REST API to synthesize text and return MP3 bytes.
    """
    if _httpx is None:
        raise ImportError("httpx is required for ElevenLabs TTS: pip install httpx")

    if not settings.ELEVENLABS_API_KEY:
        raise ValueError("ELEVENLABS_API_KEY is not set.")

    url = f"https://api.elevenlabs.io/v1/text-to-speech/{settings.ELEVENLABS_VOICE_ID}"
    headers = {
        "xi-api-key": settings.ELEVENLABS_API_KEY,
        "Content-Type": "application/json",
        "Accept": "audio/mpeg",
    }
    payload = {
        "text": text,
        "model_id": "eleven_multilingual_v2",
        "voice_settings": {"stability": 0.5, "similarity_boost": 0.75},
    }

    t0 = time.perf_counter()
    with _httpx.Client(timeout=30) as client:
        response = client.post(url, headers=headers, json=payload)
        response.raise_for_status()

    elapsed = (time.perf_counter() - t0) * 1000
    audio_bytes = response.content
    logger.info("TTS[elevenlabs] | %.0fms | %d bytes", elapsed, len(audio_bytes))
    return audio_bytes


# ── Public interface ──────────────────────────────────────────────────────────

def synthesize(text: str) -> tuple[bytes, str]:
    """
    Synthesize text using the configured TTS engine.

    Returns:
        (audio_bytes, media_type)
        e.g. (b"...", "audio/wav") or (b"...", "audio/mpeg")
    """
    engine = settings.TTS_ENGINE

    if engine == "elevenlabs":
        return _synthesize_elevenlabs(text), "audio/mpeg"

    if engine == "piper":
        return _synthesize_piper(text), "audio/wav"

    raise ValueError(
        f"Unknown TTS_ENGINE={engine!r}. Valid options: piper, elevenlabs"
    )
