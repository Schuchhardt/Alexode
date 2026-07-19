"""
Configuration loaded from environment variables.
All settings have sensible defaults so the app works out-of-the-box with
minimal setup (only ANTHROPIC_API_KEY is mandatory).
"""

import json
import os
from pathlib import Path


class Settings:
    # ── LLM ──────────────────────────────────────────────────────────────────
    ANTHROPIC_API_KEY: str = os.environ.get("ANTHROPIC_API_KEY", "")
    ANTHROPIC_MODEL: str = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5")

    # ── STT ──────────────────────────────────────────────────────────────────
    WHISPER_MODEL: str = os.environ.get("WHISPER_MODEL", "small")

    # ── TTS ──────────────────────────────────────────────────────────────────
    TTS_ENGINE: str = os.environ.get("TTS_ENGINE", "piper").lower()
    ELEVENLABS_API_KEY: str = os.environ.get("ELEVENLABS_API_KEY", "")
    ELEVENLABS_VOICE_ID: str = os.environ.get("ELEVENLABS_VOICE_ID", "EXAVITQu4vr4xnSDxMaL")
    # Path to the Piper executable (override if installed elsewhere)
    PIPER_EXECUTABLE: str = os.environ.get("PIPER_EXECUTABLE", "piper")
    # Path to Piper voice model file (.onnx)
    PIPER_VOICE_MODEL: str = os.environ.get(
        "PIPER_VOICE_MODEL",
        str(Path(__file__).parent.parent / "piper_voices" / "en_US-lessac-medium.onnx"),
    )

    # ── Session ───────────────────────────────────────────────────────────────
    SESSION_TTL_SECONDS: int = int(os.environ.get("SESSION_TTL_SECONDS", "120"))

    # ── Server ───────────────────────────────────────────────────────────────
    PORT: int = int(os.environ.get("PORT", "8000"))

    # ── MCP config file ──────────────────────────────────────────────────────
    MCP_CONFIG_PATH: str = os.environ.get(
        "MCP_CONFIG_PATH",
        str(Path(__file__).parent.parent / "mcp_config.json"),
    )

    # ── Voice system prompt ───────────────────────────────────────────────────
    SYSTEM_PROMPT: str = (
        "You are a helpful voice assistant. "
        "Keep your answers short and conversational — everything you say will be read aloud. "
        "Never use markdown, bullet lists, or special formatting. "
        "Speak in plain sentences, as if talking to someone face-to-face."
    )

    def load_mcp_servers(self) -> list[dict]:
        """Return the list of MCP server definitions from the config file."""
        try:
            with open(self.MCP_CONFIG_PATH, encoding="utf-8") as fh:
                data = json.load(fh)
            return data.get("mcp_servers", [])
        except FileNotFoundError:
            return []
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid mcp_config.json: {exc}") from exc


settings = Settings()
