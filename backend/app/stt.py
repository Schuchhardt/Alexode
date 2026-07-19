"""
Speech-to-text using faster-whisper (runs fully local).

The WhisperTranscriber is instantiated once at startup (model loading is slow)
and then reused for every request.
"""

import io
import logging
import time
from pathlib import Path

from .config import settings

logger = logging.getLogger(__name__)


class WhisperTranscriber:
    def __init__(self) -> None:
        self._model = None

    def _load_model(self):
        if self._model is None:
            from faster_whisper import WhisperModel  # type: ignore

            logger.info("Loading Whisper model: %s", settings.WHISPER_MODEL)
            self._model = WhisperModel(
                settings.WHISPER_MODEL,
                device="auto",
                compute_type="int8",
            )
            logger.info("Whisper model ready.")
        return self._model

    def transcribe(self, audio_bytes: bytes, language: str = "es") -> str:
        """
        Transcribe raw audio bytes (wav/ogg/mp3 …) and return the text.

        language defaults to "es" (Spanish) as the primary target language for
        this assistant; pass language=None to let Whisper auto-detect.
        """
        model = self._load_model()

        t0 = time.perf_counter()
        audio_file = io.BytesIO(audio_bytes)
        segments, info = model.transcribe(
            audio_file,
            language=language if language else None,
            beam_size=5,
            vad_filter=True,
        )
        text = " ".join(seg.text for seg in segments).strip()
        elapsed = (time.perf_counter() - t0) * 1000
        logger.info(
            "STT | lang=%s | %.0fms | transcript=%r",
            info.language,
            elapsed,
            text,
        )
        return text


# Module-level singleton — model is loaded lazily on the first call
transcriber = WhisperTranscriber()
