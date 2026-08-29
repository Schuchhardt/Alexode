"""Colector WAN — qué hay entre tu casa e internet.

Responde tres preguntas con consecuencias prácticas: cuál es tu IP pública,
si estás detrás de CGNAT (lo que cambia por completo cómo debes acceder a
Alexode desde fuera), y si el router tiene UPnP abierto (que permite a
cualquier aparato de la casa abrirse puertos solo).
"""

from __future__ import annotations

import re
import socket
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from .util import Probe, have, is_cgnat, is_private, run

IP_SERVICES = [
    ("cloudflare", "https://1.1.1.1/cdn-cgi/trace"),
    ("ipify", "https://api.ipify.org"),
    ("ifconfig", "https://ifconfig.me/ip"),
]

IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def public_ip() -> Probe:
    """IP pública vista desde internet, consultada a varias fuentes
    independientes (si dos coinciden, no dependemos de que una mienta)."""
    probe = Probe(name="wan.public_ip")
    answers: dict[str, str] = {}

    for name, url in IP_SERVICES:
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "netaudit/1.0"})
            with urllib.request.urlopen(request, timeout=8) as resp:
                body = resp.read(2048).decode("utf-8", errors="replace")
            match = IPV4_RE.search(body)
            if match:
                answers[name] = match.group(1)
        except Exception as exc:
            answers[name] = f"error: {type(exc).__name__}"

    valid = [ip for ip in answers.values() if IPV4_RE.fullmatch(ip or "")]
    consensus = max(set(valid), key=valid.count) if valid else ""

    probe.ok = bool(consensus)
    probe.data = {
        "sources": answers,
        "public_ip": consensus,
        "agreement": len(set(valid)) <= 1 and bool(valid),
    }
    if not consensus:
        probe.reason = "ninguna fuente devolvió una IP pública"
    return probe


def upnp_igd() -> Probe:
    """Descubre routers con UPnP/IGD activo y les pregunta su IP externa.

    Dos hallazgos en una sola prueba:
      1. Si responde, UPnP está encendido — cualquier dispositivo infectado de
         la casa puede abrirse puertos hacia internet sin pedir permiso.
      2. La IP externa que declara el router, comparada con la IP pública real,
         demuestra si hay CGNAT (otro NAT del ISP por encima del tuyo).
    """
    probe = Probe(name="wan.upnp")
    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "\r\n"
    ).encode("ascii")

    locations: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(3.0)
    try:
        sock.sendto(msearch, ("239.255.255.250", 1900))
        while True:
            try:
                raw, _addr = sock.recvfrom(4096)
            except socket.timeout:
                break
            text = raw.decode("utf-8", errors="replace")
            for line in text.splitlines():
                if line.lower().startswith("location:"):
                    loc = line.split(":", 1)[1].strip()
                    if loc not in locations:
                        locations.append(loc)
    except OSError as exc:
        probe.reason = f"no se pudo enviar SSDP: {exc}"
    finally:
        sock.close()

    probe.ok = True
    probe.data = {"upnp_enabled": bool(locations), "locations": locations}

    if not locations:
        return probe

    # Con UPnP activo, pedimos la IP externa por SOAP.
    external_ip, control_error = _upnp_external_ip(locations[0])
    probe.data["external_ip"] = external_ip
    if control_error:
        probe.data["soap_error"] = control_error
    return probe


def _upnp_external_ip(description_url: str) -> tuple[str, str]:
    """Sigue el descriptor XML del router hasta el servicio WANIPConnection y
    llama a GetExternalIPAddress."""
    try:
        with urllib.request.urlopen(description_url, timeout=6) as resp:
            xml_body = resp.read(65536)
    except Exception as exc:
        return "", f"no se pudo leer el descriptor: {type(exc).__name__}"

    try:
        root = ET.fromstring(xml_body)
    except ET.ParseError as exc:
        return "", f"XML inválido: {exc}"

    namespace = "{urn:schemas-upnp-org:device-1-0}"
    control_url = ""
    service_type = ""
    for service in root.iter(f"{namespace}service"):
        stype = service.findtext(f"{namespace}serviceType", "")
        if "WANIPConnection" in stype or "WANPPPConnection" in stype:
            control_url = service.findtext(f"{namespace}controlURL", "")
            service_type = stype
            break

    if not control_url:
        return "", "el router no expone WANIPConnection"

    base = urlparse(description_url)
    if not control_url.startswith("http"):
        control_url = f"{base.scheme}://{base.netloc}{control_url if control_url.startswith('/') else '/' + control_url}"

    body = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:GetExternalIPAddress xmlns:u="{service_type}"/>'
        "</s:Body></s:Envelope>"
    ).encode("utf-8")

    request = urllib.request.Request(
        control_url,
        data=body,
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{service_type}#GetExternalIPAddress"',
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=6) as resp:
            answer = resp.read(8192).decode("utf-8", errors="replace")
    except Exception as exc:
        return "", f"SOAP falló: {type(exc).__name__}"

    match = IPV4_RE.search(answer)
    return (match.group(1) if match else ""), ""


def path_to_internet() -> Probe:
    """Primeros saltos hacia internet. Un salto en 100.64.0.0/10 es la prueba
    directa de CGNAT; ver cuántos saltos hay antes de salir del ISP también
    dice cuánto equipo suyo hay en el camino."""
    probe = Probe(name="wan.path")
    if not have("traceroute"):
        probe.skipped = True
        probe.reason = "traceroute no está instalado (opcional: apt install traceroute)"
        return probe

    rc, out, err = run(["traceroute", "-n", "-w", "1", "-q", "1", "-m", "8", "1.1.1.1"], timeout=45)
    if rc not in (0,):
        probe.reason = err.strip() or f"traceroute devolvió {rc}"

    hops = []
    for line in out.splitlines()[1:]:
        match = IPV4_RE.search(line)
        hops.append({"raw": line.strip(), "ip": match.group(1) if match else ""})

    hop_ips = [h["ip"] for h in hops if h["ip"]]
    probe.ok = bool(hop_ips)
    probe.data = {
        "hops": hops,
        "cgnat_hops": [ip for ip in hop_ips if is_cgnat(ip)],
        "private_hops": [ip for ip in hop_ips if is_private(ip)],
    }
    return probe


def collect() -> list[Probe]:
    probes = [public_ip(), upnp_igd(), path_to_internet()]

    # Correlación final: ¿hay CGNAT? Lo decidimos cruzando las tres pruebas.
    by_name = {p.name: p for p in probes}
    public = by_name["wan.public_ip"].data.get("public_ip", "")
    router_external = by_name["wan.upnp"].data.get("external_ip", "")
    cgnat_hops = by_name["wan.path"].data.get("cgnat_hops", [])

    evidence = []
    if cgnat_hops:
        evidence.append(f"salto CGNAT en la ruta: {', '.join(cgnat_hops)}")
    if router_external and is_cgnat(router_external):
        evidence.append(f"el router declara una IP CGNAT: {router_external}")
    if router_external and public and router_external != public:
        evidence.append(
            f"la IP del router ({router_external}) no coincide con la pública ({public}): "
            "hay otro NAT del ISP por encima"
        )

    # Ausencia de evidencia no es evidencia de ausencia: si no pudimos
    # ejecutar ninguna prueba concluyente, el veredicto es "desconocido",
    # no "no hay CGNAT".
    traceroute_ran = bool(by_name["wan.path"].data.get("hops"))
    router_confirms_direct = bool(router_external and public and router_external == public)

    if evidence:
        status = "yes"
    elif router_confirms_direct:
        status = "no"
        evidence.append(f"el router declara la misma IP pública ({public}): NAT único, sin CGNAT")
    elif traceroute_ran and public:
        status = "probably_no"
        evidence.append("ningún salto en 100.64.0.0/10 y hay IP pública visible")
    else:
        status = "unknown"

    verdict = Probe(name="wan.cgnat", ok=status != "unknown")
    if status == "unknown":
        verdict.reason = (
            "sin datos concluyentes: instala traceroute o revisa la IP WAN "
            "en el panel del router y compárala con tu IP pública"
        )
    verdict.data = {
        "status": status,
        "behind_cgnat": {"yes": True, "no": False, "probably_no": False}.get(status),
        "evidence": evidence,
        "public_ip": public,
        "router_external_ip": router_external,
    }
    probes.append(verdict)
    return probes
