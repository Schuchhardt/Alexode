"""Colector LAN — el router, los dispositivos y qué tienes expuesto en casa.

Todo lo de aquí se limita a tu propia red: se consulta el gateway que ya usas
y las IPs que ya están en tu tabla ARP. No hay barrido de rangos ajenos.
"""

from __future__ import annotations

import platform
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .util import Probe, have, local_ip, run, skipped, tcp_open

# Puertos que importan en un router doméstico, con el motivo por el que miramos.
ROUTER_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet (sin cifrado, obsoleto)",
    53: "DNS",
    80: "Panel de administración sin TLS",
    443: "Panel de administración con TLS",
    445: "SMB",
    1900: "UPnP/SSDP",
    5000: "UPnP alternativo",
    7547: "TR-069/CWMP — gestión remota del ISP",
    8080: "Panel alternativo",
    8443: "Panel alternativo con TLS",
    49152: "UPnP dinámico",
}

# Prefijos MAC frecuentes en una casa. Lista corta e incrustada a propósito:
# resolver fabricantes contra una API online filtraría el inventario de tu
# casa a un tercero.
OUI: dict[str, str] = {
    "00:1A:11": "Google", "F4:F5:D8": "Google", "3C:5A:B4": "Google",
    "D8:6C:63": "Google", "A4:77:33": "Google",
    "00:17:88": "Philips Hue", "EC:B5:FA": "Philips Hue",
    "18:B4:30": "Nest", "64:16:66": "Nest",
    "44:65:0D": "Amazon", "FC:65:DE": "Amazon", "68:37:E9": "Amazon",
    "AC:63:BE": "Amazon", "50:DC:E7": "Amazon",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "00:0C:29": "VMware", "52:54:00": "QEMU/KVM", "02:42:AC": "Docker",
    "AC:DE:48": "Apple", "F0:18:98": "Apple", "A4:83:E7": "Apple",
    "3C:15:C2": "Apple", "F4:5C:89": "Apple",
    "5C:CF:7F": "Espressif (ESP8266/ESP32)", "24:0A:C4": "Espressif (ESP32)",
    "8C:AA:B5": "Espressif (ESP32)", "A0:20:A6": "Espressif",
    "EC:FA:BC": "Espressif", "30:AE:A4": "Espressif (ESP32)",
    "00:1D:D8": "Microsoft", "7C:1E:52": "Microsoft",
    "B0:BE:76": "TP-Link", "50:C7:BF": "TP-Link", "C0:06:C3": "TP-Link",
    "00:1E:58": "D-Link", "C8:BE:19": "D-Link",
    "2C:30:33": "Netgear", "A0:40:A0": "Netgear",
    "00:24:D4": "Huawei", "48:46:FB": "Huawei", "E0:24:7F": "Huawei",
    "F8:1A:67": "TP-Link", "60:32:B1": "TP-Link",
    "00:E0:4C": "Realtek", "1C:BF:CE": "Shenzhen (IoT genérico)",
}


def default_gateway() -> Probe:
    """La IP de tu router. Todo el resto del colector cuelga de este dato."""
    probe = Probe(name="lan.gateway")
    gateway = ""
    source = ""
    system = platform.system()

    if system == "Linux" and have("ip"):
        rc, out, _ = run(["ip", "route", "show", "default"])
        if rc == 0:
            match = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            if match:
                gateway, source = match.group(1), "ip route"

    if not gateway and system == "Darwin":
        rc, out, _ = run(["route", "-n", "get", "default"])
        if rc == 0:
            match = re.search(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})", out)
            if match:
                gateway, source = match.group(1), "route -n get default"

    if not gateway and have("netstat"):
        rc, out, _ = run(["netstat", "-rn"])
        if rc == 0:
            for line in out.splitlines():
                if line.split()[:1] in (["default"], ["0.0.0.0"]):
                    match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line.split(maxsplit=1)[1])
                    if match:
                        gateway, source = match.group(1), "netstat -rn"
                        break

    probe.ok = bool(gateway)
    probe.data = {"gateway": gateway, "source": source, "local_ip": local_ip()}
    if not gateway:
        probe.reason = "no se pudo determinar el gateway por defecto"
    return probe


def router_surface(gateway: str) -> Probe:
    """Qué servicios tiene abiertos tu router hacia la propia casa.

    Ojo con el 7547: es TR-069, el canal por el que el ISP administra el
    equipo de forma remota. Su presencia es el argumento más fuerte para
    poner un router propio detrás del suyo.
    """
    probe = Probe(name="lan.router_surface")
    if not gateway:
        probe.skipped = True
        probe.reason = "sin gateway conocido"
        return probe

    def check(port: int) -> tuple[int, bool]:
        return port, tcp_open(gateway, port, timeout=1.5)

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = dict(pool.map(check, ROUTER_PORTS))

    open_ports = {
        str(port): ROUTER_PORTS[port] for port, is_open in results.items() if is_open
    }

    admin_http = results.get(80, False) or results.get(8080, False)
    admin_https = results.get(443, False) or results.get(8443, False)

    probe.ok = True
    probe.data = {
        "gateway": gateway,
        "open_ports": open_ports,
        "telnet_open": results.get(23, False),
        "tr069_open": results.get(7547, False),
        "admin_http_only": bool(admin_http and not admin_https),
        "admin_reachable": bool(admin_http or admin_https),
    }
    return probe


def _vendor(mac: str) -> str:
    prefix = mac.upper().replace("-", ":")[:8]
    return OUI.get(prefix, "desconocido")


def device_inventory() -> Probe:
    """Dispositivos que tu equipo ya ha visto en la red (tabla ARP).

    Un aparato que no reconoces es, o un intruso, o algo que instalaste y
    olvidaste. Ambas respuestas son útiles."""
    probe = Probe(name="lan.devices")
    entries: list[dict] = []

    if have("ip"):
        rc, out, _ = run(["ip", "neigh", "show"])
        if rc == 0:
            for line in out.splitlines():
                match = re.match(
                    r"(\d{1,3}(?:\.\d{1,3}){3}).*?lladdr ([0-9a-f:]{17})\s+(\w+)", line, re.I
                )
                if match:
                    entries.append(
                        {"ip": match.group(1), "mac": match.group(2), "state": match.group(3)}
                    )

    if not entries and have("arp"):
        rc, out, _ = run(["arp", "-an"])
        if rc == 0:
            for line in out.splitlines():
                match = re.search(
                    r"\((\d{1,3}(?:\.\d{1,3}){3})\) at ([0-9a-f:]{1,17})", line, re.I
                )
                if match:
                    entries.append(
                        {"ip": match.group(1), "mac": match.group(2), "state": "arp"}
                    )

    for entry in entries:
        entry["vendor"] = _vendor(entry["mac"])

    if not entries:
        probe.skipped = True
        probe.reason = "no se pudo leer la tabla ARP (¿falta `ip` o `arp`?)"
        return probe

    probe.ok = True
    probe.data = {
        "count": len(entries),
        "devices": entries,
        "unknown_vendor": [e["ip"] for e in entries if e["vendor"] == "desconocido"],
    }
    return probe


def alexode_exposure(devices: list[dict], port: int = 8000) -> Probe:
    """¿Está el cerebro de Alexode abierto a toda la WiFi y sin autenticación?

    El backend de este repo no pide credenciales en /interact. Si además el
    puerto es alcanzable desde la LAN, cualquiera que entre a tu WiFi puede
    gastar tu API key de Anthropic, invocar tus herramientas MCP y leer las
    transcripciones que viajan en las cabeceras de respuesta.
    """
    probe = Probe(name="lan.alexode_exposure")
    candidates = ["127.0.0.1"] + [d["ip"] for d in devices]
    reachable: list[dict] = []

    def check(host: str) -> dict | None:
        if not tcp_open(host, port, timeout=1.0):
            return None
        finding = {"host": host, "port": port, "http_ok": False, "requires_auth": None}
        try:
            request = urllib.request.Request(
                f"http://{host}:{port}/health", headers={"User-Agent": "netaudit/1.0"}
            )
            with urllib.request.urlopen(request, timeout=3) as resp:
                body = resp.read(2048).decode("utf-8", errors="replace")
            finding["http_ok"] = True
            finding["health_body"] = body[:300]
            # Respondió 200 sin credenciales → no hay autenticación.
            finding["requires_auth"] = False
        except urllib.error.HTTPError as exc:
            finding["http_ok"] = True
            finding["status"] = exc.code
            finding["requires_auth"] = exc.code in (401, 403)
        except Exception as exc:
            finding["error"] = f"{type(exc).__name__}"
        return finding

    hosts = list(dict.fromkeys(candidates))
    with ThreadPoolExecutor(max_workers=16) as pool:
        for result in pool.map(check, hosts):
            if result:
                reachable.append(result)

    probe.ok = True
    probe.data = {
        "checked_hosts": len(hosts),
        "reachable": reachable,
        "exposed_without_auth": [
            r for r in reachable if r.get("http_ok") and r.get("requires_auth") is False
            and r["host"] != "127.0.0.1"
        ],
        "listening_locally": any(r["host"] == "127.0.0.1" for r in reachable),
    }
    return probe


def collect(alexode_port: int = 8000) -> list[Probe]:
    gateway_probe = default_gateway()
    gateway = gateway_probe.data.get("gateway", "")

    devices_probe = device_inventory()
    devices = devices_probe.data.get("devices", [])

    return [
        gateway_probe,
        router_surface(gateway) if gateway else skipped("lan.router_surface", "sin gateway"),
        devices_probe,
        alexode_exposure(devices, port=alexode_port),
    ]
