"""Colector de calidad de enlace — latencia, jitter, pérdida y bufferbloat.

La velocidad contratada casi nunca es el problema real de un WiFi doméstico.
Lo que arruina una videollamada — o el agente de voz de este repo — es la
latencia bajo carga (bufferbloat) y el jitter, y ninguno de los dos aparece
en un test de velocidad convencional.
"""

from __future__ import annotations

import threading
import time
import urllib.request

from .util import Probe, jitter, median, percentile, tcp_rtt

# Destinos de medición: anycast, presentes en casi todo el mundo, y en el 443
# para no depender de ICMP (que muchos ISP despriorizan o filtran).
TARGETS = [
    ("cloudflare", "1.1.1.1", 443),
    ("quad9", "9.9.9.9", 443),
    ("google", "8.8.8.8", 443),
]

DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes={bytes}"
UPLOAD_URL = "https://speed.cloudflare.com/__up"


def _sample_rtt(host: str, port: int, count: int, interval: float) -> tuple[list[float], int]:
    """Devuelve (rtts_ok_ms, timeouts)."""
    samples: list[float] = []
    lost = 0
    for _ in range(count):
        rtt = tcp_rtt(host, port, timeout=2.0)
        if rtt is None:
            lost += 1
        else:
            samples.append(rtt)
        time.sleep(interval)
    return samples, lost


def baseline_latency(count: int = 20, interval: float = 0.2) -> Probe:
    """Latencia con el enlace en reposo: la línea base contra la que se mide
    el bufferbloat."""
    probe = Probe(name="link.baseline_latency")
    per_target = {}
    best: list[float] = []

    for name, host, port in TARGETS:
        samples, lost = _sample_rtt(host, port, count, interval)
        total = len(samples) + lost
        entry = {
            "samples": len(samples),
            "loss_pct": round(100.0 * lost / total, 2) if total else 100.0,
        }
        if samples:
            entry.update(
                {
                    "median_ms": round(median(samples), 2),
                    "p95_ms": round(percentile(samples, 95), 2),
                    "jitter_ms": round(jitter(samples), 2),
                    "min_ms": round(min(samples), 2),
                }
            )
            # Nos quedamos con el destino más cercano: representa mejor el
            # enlace propio y no la distancia al servidor.
            if not best or min(samples) < min(best):
                best = samples
        per_target[name] = entry

    probe.data = {"per_target": per_target}
    if best:
        probe.ok = True
        probe.data.update(
            {
                "median_ms": round(median(best), 2),
                "p95_ms": round(percentile(best, 95), 2),
                "jitter_ms": round(jitter(best), 2),
                "loss_pct": round(
                    sum(t.get("loss_pct", 0) for t in per_target.values()) / len(per_target), 2
                ),
            }
        )
    else:
        probe.reason = "ningún destino respondió; ¿hay conexión a internet?"
    return probe


class _Saturator:
    """Genera carga real de descarga en segundo plano para provocar el
    encolamiento que delata el bufferbloat."""

    def __init__(self, total_bytes: int, streams: int = 4):
        self.total_bytes = total_bytes
        self.streams = streams
        self.stop = threading.Event()
        self.downloaded = 0
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self.error = ""

    def _worker(self) -> None:
        url = DOWNLOAD_URL.format(bytes=self.total_bytes // self.streams)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "netaudit/1.0"})
            with urllib.request.urlopen(request, timeout=30) as resp:
                while not self.stop.is_set():
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    with self._lock:
                        self.downloaded += len(chunk)
        except Exception as exc:  # la carga es best-effort
            if not self.error:
                self.error = f"{type(exc).__name__}: {exc}"

    def __enter__(self) -> "_Saturator":
        self.t0 = time.perf_counter()
        for _ in range(self.streams):
            thread = threading.Thread(target=self._worker, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def __exit__(self, *exc_info) -> None:
        self.stop.set()
        for thread in self._threads:
            thread.join(timeout=5)
        self.elapsed = time.perf_counter() - self.t0

    @property
    def mbps(self) -> float:
        elapsed = getattr(self, "elapsed", time.perf_counter() - self.t0)
        if elapsed <= 0:
            return 0.0
        return round((self.downloaded * 8) / elapsed / 1e6, 2)


def bufferbloat(mb: int = 100) -> Probe:
    """Latencia BAJO CARGA menos latencia en reposo = bufferbloat.

    Es la medición que convierte "a veces se pone lento" en un número, y la
    que justifica (o descarta) activar SQM/CAKE en el router.
    """
    probe = Probe(name="link.bufferbloat")

    idle, idle_lost = _sample_rtt("1.1.1.1", 443, count=10, interval=0.2)
    if not idle:
        probe.reason = "no se pudo medir la latencia en reposo"
        return probe

    idle_median = median(idle)

    with _Saturator(total_bytes=mb * 1024 * 1024) as sat:
        time.sleep(1.5)  # dejamos que las colas se llenen antes de medir
        loaded, loaded_lost = _sample_rtt("1.1.1.1", 443, count=15, interval=0.2)

    if not loaded:
        probe.reason = "no se pudo medir la latencia bajo carga"
        probe.data = {"download_mbps": sat.mbps, "load_error": sat.error}
        return probe

    loaded_median = median(loaded)
    added = loaded_median - idle_median

    # Sin carga real no hay medición válida: si la descarga falló, un
    # "added_latency" cercano a cero significaría "no pude probar", no
    # "tu enlace está sano". Reportar lo segundo sería una nota A falsa.
    MIN_LOAD_BYTES = 2 * 1024 * 1024
    load_ok = sat.downloaded >= MIN_LOAD_BYTES

    probe.ok = load_ok
    if not load_ok:
        probe.reason = (
            f"no se generó carga suficiente ({sat.downloaded / 1e6:.1f} MB); "
            f"medición descartada. {sat.error}".strip()
        )
    probe.data = {
        "idle_median_ms": round(idle_median, 2),
        "loaded_median_ms": round(loaded_median, 2),
        "loaded_p95_ms": round(percentile(loaded, 95), 2),
        "added_latency_ms": round(added, 2),
        "idle_loss_pct": round(100.0 * idle_lost / (len(idle) + idle_lost), 2),
        "loaded_loss_pct": round(100.0 * loaded_lost / (len(loaded) + loaded_lost), 2),
        "download_mbps": sat.mbps,
        "downloaded_mb": round(sat.downloaded / 1e6, 1),
        "load_error": sat.error,
        "load_valid": load_ok,
    }
    return probe


def throughput(mb: int = 50) -> Probe:
    """Velocidad de descarga sostenida. Sirve para dos cosas: contrastar lo
    contratado con lo entregado, y calcular los límites de SQM."""
    probe = Probe(name="link.throughput")
    with _Saturator(total_bytes=mb * 1024 * 1024, streams=4) as sat:
        time.sleep(8)
    if sat.downloaded == 0:
        probe.reason = sat.error or "no se descargó nada"
        return probe
    probe.ok = True
    probe.data = {
        "download_mbps": sat.mbps,
        "downloaded_mb": round(sat.downloaded / 1e6, 1),
        "seconds": round(sat.elapsed, 1),
        "error": sat.error,
    }
    return probe


def collect(with_load: bool = True, load_mb: int = 100) -> list[Probe]:
    probes = [baseline_latency()]
    if with_load:
        probes.append(throughput())
        probes.append(bufferbloat(mb=load_mb))
    return probes
