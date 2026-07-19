# ears-termux — Instrucciones de instalación en Termux (Android)

Este directorio contiene el cliente "oídos" para Android que:

1. Detecta la **wake word** de forma local (sin nube) usando `openWakeWord`.
2. Graba el comando de voz.
3. Lo envía al backend (`POST /interact`).
4. Reproduce la respuesta de audio.

---

## Requisitos previos

| Aplicación | Fuente |
|---|---|
| Termux | [F-Droid](https://f-droid.org/packages/com.termux/) (recomendado, no Play Store) |
| Termux:API | F-Droid |
| Termux:Boot | F-Droid |

> **Importante:** instala las apps desde F-Droid, no desde la Play Store.  
> La versión de la Play Store tiene restricciones que impiden el acceso al micrófono.

---

## Instalación paso a paso

### 1. Actualizar paquetes y dependencias base

```bash
pkg update && pkg upgrade -y
pkg install -y python python-numpy libsndfile portaudio termux-api
```

### 2. Instalar dependencias Python

```bash
pip install sounddevice requests openwakeword
```

> **Nota sobre `tflite-runtime`:** `openWakeWord` requiere TensorFlow Lite.  
> En ARM64 (la mayoría de teléfonos modernos) puedes probar:
> ```bash
> pip install tflite-runtime
> ```
> Si falla, busca una wheel pre-compilada para `aarch64-linux-android` en
> [Releases de openwakeword](https://github.com/dscripka/openWakeWord/releases).

### 3. Copiar los archivos del cliente

```bash
mkdir -p ~/voice-agent/wakeword_model
cp listen.py config.json ~/voice-agent/
```

Descarga el modelo de wake word `.tflite` en `~/voice-agent/wakeword_model/`.  
Modelos disponibles: <https://github.com/dscripka/openWakeWord#pre-trained-models>

### 4. Editar config.json

```bash
nano ~/voice-agent/config.json
```

Cambia `backend_url` por la dirección real de tu backend (ej. tu VPS o la IP Tailscale):

```json
{
  "backend_url": "https://tu-backend.example.com",
  "wakeword_model": "hey_jarvis",
  "sample_rate": 16000,
  "silence_timeout_ms": 1500
}
```

### 5. Dar permisos al micrófono

En Android, abre **Ajustes → Aplicaciones → Termux → Permisos** y activa
*Micrófono*.

### 6. Prueba manual

```bash
cd ~/voice-agent
python listen.py
```

Di la wake word y luego tu pregunta. Deberías escuchar la respuesta.  
Pulsa `Ctrl+C` para detener.

---

## Inicio automático con Termux:Boot

1. Abre Termux:Boot al menos una vez para que se registre como servicio.
2. Crea el script de arranque:

```bash
mkdir -p ~/.termux/boot
cat > ~/.termux/boot/voice-agent.sh << 'EOF'
#!/data/data/com.termux/files/usr/bin/sh
termux-wake-lock
cd ~/voice-agent
python listen.py >> ~/voice-agent/listen.log 2>&1
EOF
chmod +x ~/.termux/boot/voice-agent.sh
```

### Excluir Termux de la optimización de batería

1. **Ajustes → Batería → Optimización de batería** (puede variar según fabricante).
2. Busca **Termux** y selecciona **No optimizar**.
3. Repite para **Termux:API** y **Termux:Boot**.

En marcas como Xiaomi/MIUI o Samsung puede haber ajustes adicionales en
"Administrador de energía" — desactiva las restricciones de fondo para Termux.

---

## Auto-reinicio si el script falla

El script tiene un `try/except` interno que reinicia el loop automáticamente
ante errores inesperados (esperando 3 s entre intentos).

Para protección adicional a nivel de shell, puedes envolver el script:

```bash
while true; do
  python ~/voice-agent/listen.py >> ~/voice-agent/listen.log 2>&1
  echo "$(date) — script crashed, restarting in 5s" >> ~/voice-agent/listen.log
  sleep 5
done
```

---

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `sounddevice` no encuentra el micrófono | Comprueba los permisos de micrófono en Android y que `termux-microphone-test` funcione |
| `openwakeword` falla al importar | Verifica que `tflite-runtime` esté instalado; prueba `python -c "import tflite_runtime"` |
| El backend devuelve error 422 | El audio grabado estaba vacío o era demasiado corto; comprueba el micrófono |
| No se escucha respuesta | Verifica que Termux:API esté instalado y que `termux-media-player play <file>` funcione |
