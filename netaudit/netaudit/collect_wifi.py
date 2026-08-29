"""Colector WiFi (radio) — cifrado, potencia y congestión de canal.

Aquí se juntan las dos mitades del encargo: el cifrado del SSID es seguridad
pura, y la elección de canal es la mejora de rendimiento con mejor relación
esfuerzo/beneficio en un edificio con vecinos.
"""

from __future__ import annotations

import json
import platform
import re

from .util import Probe, have, run, skipped

# Canales que no se solapan en 2.4 GHz. Cualquier otro se pisa con dos vecinos
# a la vez, así que solo consideramos estos tres como destino.
NON_OVERLAPPING_24 = [1, 6, 11]


def _band(channel: int) -> str:
    if 1 <= channel <= 14:
        return "2.4GHz"
    if 32 <= channel <= 177:
        return "5GHz"
    if channel >= 1 and channel <= 233:
        return "6GHz"
    return "?"


def _signal_weight(rssi_dbm: float) -> float:
    """Un vecino fuerte estorba mucho más que uno lejano. Normalizamos
    -90 dBm (irrelevante) a 0 y -30 dBm (pegado a ti) a 1."""
    return max(0.0, min(1.0, (rssi_dbm + 90.0) / 60.0))


def _overlap(delta: int) -> float:
    """Solapamiento entre dos canales de 2.4 GHz separados por `delta`.
    Cada canal ocupa ~20 MHz y están espaciados 5 MHz: a 5 de distancia ya
    no se pisan."""
    return max(0.0, (5 - abs(delta)) / 5.0)


# ── Lectura del sistema ───────────────────────────────────────────────────────

def _scan_nmcli() -> tuple[list[dict], str]:
    """NetworkManager (la mayoría de escritorios Linux)."""
    fields = "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY"
    rc, out, err = run(["nmcli", "-t", "-f", fields, "dev", "wifi", "list", "--rescan", "yes"], timeout=40)
    if rc != 0:
        return [], err.strip() or f"nmcli devolvió {rc}"

    networks = []
    for line in out.splitlines():
        if not line.strip():
            continue
        # nmcli escapa los ':' internos (los del BSSID) como '\:'
        parts = re.split(r"(?<!\\):", line)
        parts = [p.replace("\\:", ":") for p in parts]
        if len(parts) < 8:
            continue
        in_use, ssid, bssid, chan, freq, rate, signal, security = parts[:8]
        try:
            channel = int(chan)
        except ValueError:
            continue
        # nmcli entrega SIGNAL como 0-100, no como dBm. Aproximamos a dBm
        # con la conversión lineal que usa el propio NetworkManager.
        try:
            quality = int(signal)
        except ValueError:
            quality = 0
        networks.append(
            {
                "ssid": ssid or "(oculto)",
                "bssid": bssid,
                "channel": channel,
                "band": _band(channel),
                "freq": freq,
                "rate": rate,
                "signal_pct": quality,
                "rssi_dbm": round(quality / 2.0 - 100, 1),
                "security": security or "OPEN",
                "in_use": in_use.strip() == "*",
            }
        )
    return networks, ""


def _scan_macos() -> tuple[list[dict], str]:
    """macOS moderno: el binario `airport` fue retirado, pero system_profiler
    sigue entregando el escaneo completo en JSON."""
    rc, out, err = run(["system_profiler", "-json", "SPAirPortDataType"], timeout=60)
    if rc != 0:
        return [], err.strip() or f"system_profiler devolvió {rc}"
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        return [], f"JSON inválido: {exc}"

    networks = []
    for iface in data.get("SPAirPortDataType", []):
        for entry in iface.get("spairport_airport_interfaces", []):
            for net in entry.get("spairport_airport_other_local_wireless_networks", []):
                channel_raw = str(net.get("spairport_network_channel", ""))
                match = re.search(r"\d+", channel_raw)
                if not match:
                    continue
                channel = int(match.group(0))
                rssi = net.get("spairport_signal_noise", "")
                rssi_match = re.search(r"(-?\d+)\s*dBm", str(rssi))
                networks.append(
                    {
                        "ssid": net.get("_name", "(oculto)"),
                        "bssid": net.get("spairport_network_bssid", ""),
                        "channel": channel,
                        "band": _band(channel),
                        "rssi_dbm": float(rssi_match.group(1)) if rssi_match else -80.0,
                        "security": net.get("spairport_security_mode", "?"),
                        "in_use": False,
                    }
                )
    return networks, ""


def _scan_termux() -> tuple[list[dict], str]:
    """Android vía Termux:API — útil porque el 'oído' de Alexode vive ahí."""
    rc, out, err = run(["termux-wifi-scaninfo"], timeout=30)
    if rc != 0:
        return [], err.strip() or "termux-wifi-scaninfo no disponible"
    try:
        entries = json.loads(out)
    except json.JSONDecodeError as exc:
        return [], f"JSON inválido: {exc}"

    networks = []
    for net in entries:
        freq = net.get("frequency_mhz", 0)
        if 2412 <= freq <= 2484:
            channel = (freq - 2407) // 5
        elif freq >= 5000:
            channel = (freq - 5000) // 5
        else:
            continue
        networks.append(
            {
                "ssid": net.get("ssid") or "(oculto)",
                "bssid": net.get("bssid", ""),
                "channel": int(channel),
                "band": _band(int(channel)),
                "rssi_dbm": float(net.get("rssi", -80)),
                "security": net.get("capabilities", "?"),
                "in_use": False,
            }
        )
    return networks, ""


def scan() -> Probe:
    probe = Probe(name="wifi.scan")
    system = platform.system()
    networks: list[dict] = []
    error = ""
    tool = ""

    if system == "Linux" and have("nmcli"):
        networks, error = _scan_nmcli()
        tool = "nmcli"
    elif system == "Darwin":
        networks, error = _scan_macos()
        tool = "system_profiler"

    if not networks and have("termux-wifi-scaninfo"):
        networks, error = _scan_termux()
        tool = "termux-wifi-scaninfo"

    if not networks:
        probe.skipped = True
        probe.reason = error or (
            "no se encontró herramienta de escaneo WiFi "
            "(Linux: nmcli · macOS: system_profiler · Android: termux-wifi-scaninfo). "
            "Ejecuta este colector desde un equipo conectado por WiFi."
        )
        return probe

    probe.ok = True
    probe.data = {"tool": tool, "count": len(networks), "networks": networks}
    return probe


# ── Análisis de congestión ────────────────────────────────────────────────────

def congestion(networks: list[dict]) -> Probe:
    """Puntúa cada canal por interferencia ponderada y recomienda uno.

    El puntaje de un canal candidato es la suma de (solapamiento × fuerza) de
    todas las redes vecinas. Menor puntaje = canal más limpio.
    """
    probe = Probe(name="wifi.congestion")
    if not networks:
        probe.skipped = True
        probe.reason = "sin datos de escaneo"
        return probe

    per_channel: dict[int, int] = {}
    for net in networks:
        per_channel[net["channel"]] = per_channel.get(net["channel"], 0) + 1

    nets_24 = [n for n in networks if n["band"] == "2.4GHz"]
    scores_24 = {}
    for candidate in NON_OVERLAPPING_24:
        score = 0.0
        for net in nets_24:
            score += _overlap(net["channel"] - candidate) * _signal_weight(net["rssi_dbm"])
        scores_24[candidate] = round(score, 3)

    nets_5 = [n for n in networks if n["band"] == "5GHz"]
    used_5 = sorted({n["channel"] for n in nets_5})
    scores_5 = {}
    for net in nets_5:
        scores_5[net["channel"]] = round(
            scores_5.get(net["channel"], 0.0) + _signal_weight(net["rssi_dbm"]), 3
        )

    best_24 = min(scores_24, key=lambda c: scores_24[c]) if scores_24 else None

    probe.ok = True
    probe.data = {
        "aps_total": len(networks),
        "aps_24ghz": len(nets_24),
        "aps_5ghz": len(nets_5),
        "per_channel_count": dict(sorted(per_channel.items())),
        "score_24ghz": scores_24,
        "best_channel_24ghz": best_24,
        "used_channels_5ghz": used_5,
        "score_5ghz": scores_5,
    }
    return probe


def current_link(networks: list[dict]) -> Probe:
    """La red a la que estás conectado: cifrado, potencia y banda."""
    probe = Probe(name="wifi.current")
    active = [n for n in networks if n.get("in_use")]

    if not active and have("termux-wifi-connectioninfo"):
        rc, out, _ = run(["termux-wifi-connectioninfo"], timeout=15)
        if rc == 0:
            try:
                info = json.loads(out)
                probe.ok = True
                probe.data = {
                    "ssid": info.get("ssid", "").strip('"'),
                    "bssid": info.get("bssid", ""),
                    "rssi_dbm": info.get("rssi"),
                    "frequency_mhz": info.get("frequency_mhz"),
                    "link_speed_mbps": info.get("link_speed_mbps"),
                    "source": "termux",
                }
                return probe
            except json.JSONDecodeError:
                pass

    if not active:
        probe.skipped = True
        probe.reason = "no se identificó la red activa (¿estás por cable?)"
        return probe

    net = active[0]
    security = net.get("security", "")
    probe.ok = True
    probe.data = {
        **net,
        "wpa3": "WPA3" in security.upper() or "SAE" in security.upper(),
        "wpa2": "WPA2" in security.upper(),
        "weak_crypto": bool(
            re.search(r"\bWEP\b|\bTKIP\b", security.upper())
            or security.strip().upper() in ("", "OPEN", "--", "NONE")
        ),
    }
    return probe


def collect() -> list[Probe]:
    scan_probe = scan()
    networks = scan_probe.data.get("networks", [])
    if not networks:
        return [
            scan_probe,
            skipped("wifi.congestion", "sin escaneo"),
            skipped("wifi.current", "sin escaneo"),
        ]
    return [scan_probe, current_link(networks), congestion(networks)]
