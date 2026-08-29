# Voice Agent (Alexode)

Asistente de voz personal tipo Alexa/Google Home con:

- **Wake word local** — sin depender de la nube para detectar la palabra de activación.
- **LLM intercambiable** — arranca con Claude (Anthropic), configurable sin reescribir nada.
- **Tool calling vía MCP** — herramientas declaradas en un archivo JSON externo.
- **Hardware desacoplado del backend** — el teléfono Android (Fase 1) y el futuro ESP32 (Fase 3) hablan exactamente el mismo contrato HTTP con el cerebro.

```
┌─────────────────────┐        POST /interact         ┌──────────────────────────────┐
│   CLIENTE "OÍDOS"    │  (audio del comando de voz)   │      BACKEND "CEREBRO"       │
│                      │ ─────────────────────────────▶│                              │
│ Fase 1: Termux       │                                │  1. STT (faster-whisper)    │
│ (Android)            │        audio de respuesta      │  2. LLM + MCP tools (Claude) │
│                      │ ◀───────────────────────────── │  3. TTS (Piper/ElevenLabs)  │
│ Fase 3: ESP32        │                                │                              │
└─────────────────────┘                                └──────────────────────────────┘
                                                                     │
                                                                     ▼
                                                          ┌──────────────────────┐
                                                          │  MCP Servers (tools)  │
                                                          │  (definidos en JSON)  │
                                                          └──────────────────────┘
```

## Seguridad de la red de casa

El backend vive en tu LAN y el "oído" le habla por WiFi, así que la red es parte
del sistema. En [`netaudit/`](netaudit/) hay una herramienta de auditoría sin
dependencias que mide tu red (DNS, bufferbloat, canales WiFi, exposición del
router) y entrega acciones priorizadas:

```bash
cd netaudit && python3 -m netaudit run
```

El plan de endurecimiento está en [`netaudit/HARDENING.md`](netaudit/HARDENING.md),
e incluye los tres arreglos pendientes del backend: token compartido en
`/interact`, publicar el puerto solo en la interfaz de confianza, y TLS.

## Estructura de carpetas

```
voice-agent/
├── backend/
│   ├── app/
│   │   ├── main.py       # FastAPI, endpoints /interact y /interact/end
│   │   ├── stt.py        # faster-whisper (STT local)
│   │   ├── llm.py        # Anthropic SDK + mcp_servers
│   │   ├── tts.py        # Piper (local) o ElevenLabs (cloud)
│   │   ├── session.py    # historial en memoria con TTL
│   │   └── config.py     # variables de entorno
│   ├── mcp_config.json   # servidores MCP (editar sin tocar código)
│   ├── requirements.txt
│   ├── Dockerfile
│   └── docker-compose.yml
├── ears-termux/
│   ├── listen.py         # detección wake word + grabación + POST + playback
│   ├── wakeword_model/   # coloca aquí el .tflite del modelo
│   ├── config.json       # URL del backend, modelo de wake word, etc.
│   └── README.md         # instrucciones de instalación en Termux
└── README.md
```

---

## Inicio rápido — Backend

### 1. Variables de entorno

Crea un archivo `.env` en `backend/` (o exporta las variables):

```dotenv
ANTHROPIC_API_KEY=sk-ant-...
ANTHROPIC_MODEL=claude-sonnet-5   # modelo por defecto
WHISPER_MODEL=small               # o "medium" para mejor precisión
TTS_ENGINE=piper                  # o "elevenlabs"
ELEVENLABS_API_KEY=               # solo si TTS_ENGINE=elevenlabs
SESSION_TTL_SECONDS=120
PORT=8000
```

### 2. Lanzar con Docker Compose

```bash
cd backend
docker compose up --build
```

El backend queda accesible en `http://localhost:8000`.

### 3. Prueba con curl

```bash
curl -X POST http://localhost:8000/interact \
  -F "audio=@/ruta/a/comando.wav" \
  -F "session_id=test-session" \
  --output respuesta.wav
```

Cabeceras de respuesta útiles:
- `X-Transcript` — texto transcrito por Whisper.
- `X-Response-Text` — texto generado por el LLM.
- `X-Tools-Called` — tools MCP que se invocaron (JSON array).
- `X-Session-Id` — session_id canónico de este turno.

### 4. Configurar herramientas MCP

Edita `backend/mcp_config.json` para añadir o quitar servidores MCP:

```json
{
  "mcp_servers": [
    {
      "type": "url",
      "url": "https://mi-servidor-mcp.example.com/sse",
      "name": "mis-herramientas"
    }
  ]
}
```

No es necesario reiniciar el backend — el archivo se lee en cada petición.

---

## Inicio rápido — Cliente Termux (Android)

Consulta [`ears-termux/README.md`](ears-termux/README.md) para las instrucciones
completas de instalación, auto-arranque y solución de problemas.

---

## Roadmap

| Milestone | Entregable | Criterio de éxito |
|---|---|---|
| M1 | Backend mínimo: `/interact` STT + LLM + TTS | `curl` audio in → audio out |
| M2 | MCP tools reales | LLM ejecuta al menos una tool end-to-end |
| M3 | Sesión conversacional con TTL | Conversación de 2+ turnos |
| M4 | Cliente Termux: wake word + POST + playback | Funciona con teléfono en mesa |
| M5 | Persistencia Android (boot, wake lock, auto-restart) | Sobrevive reinicio |
| M6 | Cliente ESP32 | Mismo backend, sin cambios |

---

## Variables de entorno — referencia completa

| Variable | Default | Descripción |
|---|---|---|
| `ANTHROPIC_API_KEY` | *(requerida)* | API key de Anthropic |
| `ANTHROPIC_MODEL` | `claude-sonnet-5` | Modelo LLM |
| `WHISPER_MODEL` | `small` | Modelo Whisper (`tiny`, `small`, `medium`, `large`) |
| `TTS_ENGINE` | `piper` | Motor TTS: `piper` o `elevenlabs` |
| `ELEVENLABS_API_KEY` | — | API key de ElevenLabs (solo si `TTS_ENGINE=elevenlabs`) |
| `ELEVENLABS_VOICE_ID` | `EXAVITQu4vr4xnSDxMaL` | ID de voz de ElevenLabs |
| `PIPER_EXECUTABLE` | `piper` | Ruta al binario de Piper |
| `PIPER_VOICE_MODEL` | `piper_voices/en_US-lessac-medium.onnx` | Modelo de voz Piper |
| `SESSION_TTL_SECONDS` | `120` | TTL de inactividad de sesión (segundos) |
| `PORT` | `8000` | Puerto del servidor |
| `MCP_CONFIG_PATH` | `mcp_config.json` | Ruta al archivo de configuración MCP |