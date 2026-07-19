#!/usr/bin/env python3
"""
Voice-agent ears — Termux/Android client
=========================================
Runs as a background service after device boot.

Flow:
  1. Record short windows (~1 s) into a circular buffer.
  2. Run openWakeWord on the buffer to detect the wake word.
  3. On detection → record the command (with VAD / silence timeout).
  4. POST audio to {backend_url}/interact.
  5. Play the audio response with termux-media-player.
  6. Back to step 1.

Requirements (install in Termux):
  pip install openwakeword sounddevice numpy requests
  pkg install termux-api
"""

import json
import logging
import os
import subprocess
import sys
import tempfile
import time
import threading
import wave
from collections import deque
from pathlib import Path
from typing import Optional

import numpy as np
import requests

try:
    import sounddevice as sd
except ImportError as _sd_err:
    raise ImportError(
        "sounddevice is required: pip install sounddevice\n"
        "On Termux you also need: pkg install portaudio"
    ) from _sd_err

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────

CONFIG_PATH = Path(__file__).parent / "config.json"


def load_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as fh:
        return json.load(fh)


# ── Wake word detection ───────────────────────────────────────────────────────

class WakeWordDetector:
    """Thin wrapper around openWakeWord."""

    def __init__(self, model_name: str) -> None:
        from openwakeword.model import Model  # type: ignore

        model_dir = Path(__file__).parent / "wakeword_model"
        # openWakeWord accepts a pre-trained model name or a path to a .tflite file
        model_path = model_dir / f"{model_name}.tflite"
        if model_path.exists():
            self._model = Model(wakeword_models=[str(model_path)])
        else:
            # Fall back to a bundled model by name (e.g. "hey_jarvis")
            self._model = Model(wakeword_models=[model_name])
        logger.info("Wake word model loaded: %s", model_name)

    def predict(self, audio_chunk: np.ndarray) -> bool:
        """Return True if the wake word was detected in this chunk."""
        scores = self._model.predict(audio_chunk)
        return any(v > 0.5 for v in scores.values())


# ── Audio helpers ─────────────────────────────────────────────────────────────

def record_command(
    sample_rate: int,
    silence_timeout_ms: int,
    max_duration_s: float = 10.0,
) -> np.ndarray:
    """
    Record audio until silence_timeout_ms of silence or max_duration_s.
    Returns a 1-D int16 numpy array.
    """
    chunk_ms = 100
    chunk_samples = int(sample_rate * chunk_ms / 1000)
    silence_chunks = silence_timeout_ms // chunk_ms
    silence_threshold = 500  # RMS amplitude below this → silence

    frames: list[np.ndarray] = []
    silent_count = 0

    logger.info("Recording command (silence timeout %d ms)…", silence_timeout_ms)
    with sd.InputStream(samplerate=sample_rate, channels=1, dtype="int16") as stream:
        start = time.time()
        while time.time() - start < max_duration_s:
            chunk, _ = stream.read(chunk_samples)
            frames.append(chunk.flatten())
            rms = int(np.sqrt(np.mean(chunk.astype(np.float32) ** 2)))
            if rms < silence_threshold:
                silent_count += 1
                if silent_count >= silence_chunks:
                    logger.debug("Silence detected — stopping recording")
                    break
            else:
                silent_count = 0

    return np.concatenate(frames) if frames else np.array([], dtype=np.int16)


def save_wav(audio: np.ndarray, sample_rate: int, path: str) -> None:
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)  # int16 = 2 bytes
        wf.setframerate(sample_rate)
        wf.writeframes(audio.tobytes())


def play_audio(path: str) -> None:
    """Play audio using termux-media-player (Termux:API required)."""
    try:
        subprocess.run(
            ["termux-media-player", "play", path],
            check=True,
            timeout=60,
        )
        # Wait until playback finishes (termux-media-player is non-blocking)
        time.sleep(1)
        subprocess.run(["termux-media-player", "info"], check=False)
    except FileNotFoundError:
        logger.warning(
            "termux-media-player not found; skipping playback. "
            "Install Termux:API and run: pkg install termux-api"
        )
    except subprocess.CalledProcessError as exc:
        logger.error("Playback error: %s", exc)


# ── Backend interaction ───────────────────────────────────────────────────────

def send_to_backend(
    audio_path: str,
    backend_url: str,
    session_id: Optional[str],
    timeout: int = 60,
) -> tuple[bytes, str, Optional[str]]:
    """
    POST audio to /interact and return (audio_bytes, new_session_id, response_text).
    """
    url = backend_url.rstrip("/") + "/interact"
    data: dict = {}
    if session_id:
        data["session_id"] = session_id

    with open(audio_path, "rb") as fh:
        resp = requests.post(
            url,
            files={"audio": ("command.wav", fh, "audio/wav")},
            data=data,
            timeout=timeout,
        )

    resp.raise_for_status()

    new_session_id = resp.headers.get("X-Session-Id", session_id)
    response_text = resp.headers.get("X-Response-Text", "")
    tools_called = resp.headers.get("X-Tools-Called", "[]")
    logger.info(
        "Backend response | session=%s | text=%r | tools=%s",
        new_session_id,
        response_text[:80],
        tools_called,
    )
    return resp.content, new_session_id, response_text


def end_session(backend_url: str, session_id: str) -> None:
    try:
        requests.post(
            backend_url.rstrip("/") + "/interact/end",
            json={"session_id": session_id},
            timeout=10,
        )
    except Exception as exc:
        logger.warning("Could not end session: %s", exc)


# ── Main loop ─────────────────────────────────────────────────────────────────

def main() -> None:
    config = load_config()
    backend_url: str = config["backend_url"]
    wakeword_model: str = config.get("wakeword_model", "hey_jarvis")
    sample_rate: int = config.get("sample_rate", 16000)
    silence_timeout_ms: int = config.get("silence_timeout_ms", 1500)

    detector = WakeWordDetector(wakeword_model)

    session_id: Optional[str] = None

    # Circular buffer of ~2 s of audio (for wake word detection)
    buffer_samples = sample_rate * 2
    buffer: deque[np.ndarray] = deque(maxlen=buffer_samples // 512)

    logger.info(
        "Listening for wake word '%s' … (backend: %s)",
        wakeword_model,
        backend_url,
    )

    while True:
        try:
            # ── Wake word detection loop ──────────────────────────────────────
            detected = False
            with sd.InputStream(samplerate=sample_rate, channels=1, dtype="int16") as stream:
                while not detected:
                    chunk, _ = stream.read(512)
                    flat = chunk.flatten()
                    buffer.append(flat)
                    if detector.predict(flat):
                        logger.info("Wake word detected!")
                        detected = True

            # ── Record command ────────────────────────────────────────────────
            audio = record_command(sample_rate, silence_timeout_ms)
            if len(audio) < sample_rate // 2:
                logger.warning("Recorded audio too short — ignoring")
                continue

            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
                wav_path = tmp.name
            save_wav(audio, sample_rate, wav_path)

            # ── Send to backend ───────────────────────────────────────────────
            try:
                response_audio, session_id, _ = send_to_backend(
                    wav_path, backend_url, session_id
                )
            except requests.HTTPError as exc:
                logger.error("Backend HTTP error: %s", exc)
                continue
            except requests.RequestException as exc:
                logger.error("Backend connection error: %s", exc)
                continue
            finally:
                Path(wav_path).unlink(missing_ok=True)

            # ── Save and play response ────────────────────────────────────────
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
                resp_path = tmp.name
                tmp.write(response_audio)

            play_audio(resp_path)
            Path(resp_path).unlink(missing_ok=True)

        except KeyboardInterrupt:
            logger.info("Interrupted — shutting down.")
            if session_id:
                end_session(backend_url, session_id)
            break
        except Exception as exc:
            logger.exception("Unexpected error: %s — restarting loop in 3 s", exc)
            time.sleep(3)


if __name__ == "__main__":
    main()
