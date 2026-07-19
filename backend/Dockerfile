# ─── Stage 1: builder (install heavy deps with build tools) ────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# System deps required by faster-whisper / ctranslate2
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libsndfile1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --prefix=/install --no-cache-dir -r requirements.txt


# ─── Stage 2: runtime ──────────────────────────────────────────────────────
FROM python:3.11-slim AS runtime

WORKDIR /app

# Runtime system libraries
RUN apt-get update && apt-get install -y --no-install-recommends \
        libsndfile1 \
        # piper TTS binary is downloaded/mounted at runtime — no extra deps here
    && rm -rf /var/lib/apt/lists/*

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

# Copy application source
COPY app/ ./app/
COPY mcp_config.json .

# Non-root user for security
RUN useradd --no-create-home --shell /bin/false appuser
USER appuser

ENV PORT=8000
EXPOSE ${PORT}

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"]
