"""Utilidades compartidas por los colectores.

Sin dependencias externas: todo stdlib, para que corra igual en Linux,
macOS y Termux sin instalar nada.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any


# ── Ejecución de comandos del sistema ─────────────────────────────────────────

def have(cmd: str) -> bool:
    """¿Existe este binario en el PATH?"""
    return shutil.which(cmd) is not None


def run(cmd: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    """Ejecuta un comando y devuelve (rc, stdout, stderr). Nunca lanza."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"comando no encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout tras {timeout}s"
    except Exception as exc:  # pragma: no cover - defensivo
        return 1, "", str(exc)


# ── Resultado de una prueba ───────────────────────────────────────────────────

@dataclass
class Probe:
    """Resultado de una medición individual.

    `status` es el hecho observado; la interpretación vive en rules.py.
    Separar medición de juicio es lo que permite auditar las decisiones.
    """

    name: str
    ok: bool = False
    skipped: bool = False
    reason: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "skipped": self.skipped,
            "reason": self.reason,
            "data": self.data,
        }


def skipped(name: str, reason: str) -> Probe:
    return Probe(name=name, ok=False, skipped=True, reason=reason)


# ── Red ───────────────────────────────────────────────────────────────────────

def tcp_rtt(host: str, port: int, timeout: float = 2.0) -> float | None:
    """RTT de un handshake TCP en ms, o None si falla.

    Usamos TCP en vez de ICMP porque no requiere privilegios de root y
    funciona igual en Termux, donde los raw sockets están vetados.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.connect((host, port))
        return (time.perf_counter() - t0) * 1000.0
    except OSError:
        return None
    finally:
        sock.close()


def tcp_open(host: str, port: int, timeout: float = 1.0) -> bool:
    return tcp_rtt(host, port, timeout) is not None


def local_ip() -> str | None:
    """IP local en la interfaz que sale a internet (no envía tráfico)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def is_private(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
    except (ValueError, AttributeError):
        return False
    if len(parts) != 4:
        return False
    a, b = parts[0], parts[1]
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
        or (a == 169 and b == 254)
    )


def is_cgnat(ip: str) -> bool:
    """100.64.0.0/10 — el rango que los ISP usan para NAT de nivel operador."""
    try:
        parts = [int(x) for x in ip.split(".")]
    except (ValueError, AttributeError):
        return False
    return len(parts) == 4 and parts[0] == 100 and 64 <= parts[1] <= 127


# ── Estadística ───────────────────────────────────────────────────────────────

def percentile(values: list[float], pct: float) -> float:
    """Percentil por interpolación lineal. `values` no necesita venir ordenado."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * (pct / 100.0)
    low = int(pos)
    high = min(low + 1, len(ordered) - 1)
    frac = pos - low
    return ordered[low] * (1 - frac) + ordered[high] * frac


def median(values: list[float]) -> float:
    return percentile(values, 50)


def jitter(values: list[float]) -> float:
    """Jitter como media de las diferencias absolutas entre muestras
    consecutivas (equivalente a la definición de RFC 3550 sin suavizado)."""
    if len(values) < 2:
        return 0.0
    deltas = [abs(values[i] - values[i - 1]) for i in range(1, len(values))]
    return sum(deltas) / len(deltas)


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False)
