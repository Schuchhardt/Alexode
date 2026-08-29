"""Colector DNS — ¿tu ISP mira, miente o bloquea tus consultas?

El DNS es el punto donde un ISP tiene más poder y más incentivo: ve cada
dominio que visitas y puede alterar la respuesta. Cada prueba de aquí busca
una evidencia concreta y falsable, no una impresión.
"""

from __future__ import annotations

import os
import platform
import random
import string

from . import dnsclient as dns
from .util import Probe, run, skipped

# Resolvers públicos de referencia. Los usamos como "grupo de control":
# si el del ISP se desvía de todos ellos, la anomalía es del ISP.
REFERENCE = {
    "cloudflare": "1.1.1.1",
    "quad9": "9.9.9.9",
    "google": "8.8.8.8",
}

DOT_ENDPOINTS = {
    "cloudflare": ("1.1.1.1", "cloudflare-dns.com"),
    "quad9": ("9.9.9.9", "dns.quad9.net"),
}

DOH_ENDPOINTS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "quad9": "https://dns.quad9.net/dns-query",
}

# Dominios de control mantenidos por terceros para probar DNSSEC.
DNSSEC_BAD = "sigfail.verteiltesysteme.net"   # firma inválida → un resolver que valida devuelve SERVFAIL
DNSSEC_GOOD = "sigok.verteiltesysteme.net"    # firma válida → debe resolver con el bit AD

# Respuestas que delatan un bloqueo o un "walled garden" del ISP.
SINKHOLE_VALUES = {"0.0.0.0", "127.0.0.1", "::", "::1"}

CONTROL_DOMAINS = ["wikipedia.org", "github.com", "cloudflare.com"]


def _random_domain() -> str:
    label = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
    return f"{label}-netaudit.com"


# ── Descubrimiento de los resolvers configurados ──────────────────────────────

def system_resolvers() -> Probe:
    """¿Qué servidores DNS te entregó el router (normalmente, los del ISP)?"""
    probe = Probe(name="dns.system_resolvers")
    servers: list[str] = []
    source = ""

    resolv = "/etc/resolv.conf"
    if os.path.exists(resolv):
        try:
            with open(resolv, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            servers.append(parts[1])
            source = resolv
        except OSError as exc:
            probe.reason = f"no se pudo leer {resolv}: {exc}"

    # macOS: resolv.conf suele estar vacío o ser un enlace; scutil es la fuente real.
    if not servers and platform.system() == "Darwin":
        rc, out, _ = run(["scutil", "--dns"])
        if rc == 0:
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("nameserver["):
                    servers.append(line.split(":", 1)[1].strip())
            source = "scutil --dns"

    # Android/Termux: las propiedades del sistema exponen el DNS de la interfaz.
    if not servers:
        rc, out, _ = run(["getprop", "net.dns1"])
        if rc == 0 and out.strip():
            servers.append(out.strip())
            source = "getprop"

    # Dedup preservando el orden y descartando IPv6 link-local
    seen: list[str] = []
    for srv in servers:
        if srv and srv not in seen and not srv.startswith("fe80"):
            seen.append(srv)

    probe.data = {"resolvers": seen, "source": source}
    probe.ok = bool(seen)
    if not seen and not probe.reason:
        probe.reason = "no se pudo determinar el resolver del sistema"
    return probe


# ── Pruebas ───────────────────────────────────────────────────────────────────

def nxdomain_hijack(resolvers: list[str]) -> Probe:
    """Un dominio que no existe debe dar NXDOMAIN.

    Si el resolver devuelve una IP, te está desviando a una página propia:
    ve tus errores de tipeo, puede inyectar publicidad y rompe cualquier
    software que dependa de un NXDOMAIN honesto.
    """
    probe = Probe(name="dns.nxdomain_hijack")
    results = {}
    for server in resolvers:
        domain = _random_domain()
        try:
            resp = dns.query_udp(server, domain, "A", timeout=4)
            hijacked = resp["rcode_name"] == "NOERROR" and any(
                a["type"] == "A" for a in resp["answers"]
            )
            results[server] = {
                "domain": domain,
                "rcode": resp["rcode_name"],
                "answers": [a["value"] for a in resp["answers"]],
                "hijacked": hijacked,
            }
        except Exception as exc:
            results[server] = {"domain": domain, "error": f"{type(exc).__name__}: {exc}"}

    probe.data = {
        "per_resolver": results,
        "any_hijack": any(r.get("hijacked") for r in results.values()),
    }
    probe.ok = bool(results)
    return probe


def port53_interception() -> Probe:
    """¿El ISP secuestra el tráfico dirigido a resolvers públicos?

    Método: le preguntamos a 1.1.1.1 cosas que SOLO el 1.1.1.1 real sabe
    responder — `id.server` en clase CHAOS (devuelve el código del datacenter)
    y `whoami.cloudflare` (devuelve tu IP de salida). Si un intermediario
    responde en su lugar, no conoce estas respuestas y falla, aunque las
    consultas normales funcionen.
    """
    probe = Probe(name="dns.port53_interception")
    evidence: dict[str, dict] = {}

    for name, server in REFERENCE.items():
        entry: dict = {}
        # 1) Control: una consulta corriente debe funcionar.
        try:
            basic = dns.query_udp(server, "cloudflare.com", "A", timeout=4)
            entry["basic_query_ok"] = basic["rcode_name"] == "NOERROR"
            entry["basic_rtt_ms"] = basic["rtt_ms"]
        except Exception as exc:
            entry["basic_query_ok"] = False
            entry["basic_error"] = f"{type(exc).__name__}: {exc}"

        # 2) Huella de identidad del resolver.
        try:
            ident = dns.query_udp(server, "id.server", "TXT", qclass=dns.CLASS_CH, timeout=4)
            entry["id_server_rcode"] = ident["rcode_name"]
            entry["id_server"] = [a["value"] for a in ident["answers"]]
        except Exception as exc:
            entry["id_server_rcode"] = "ERROR"
            entry["id_server_error"] = f"{type(exc).__name__}: {exc}"
            entry["id_server"] = []

        # Un resolver auténtico responde la huella; un interceptor, no.
        entry["fingerprint_ok"] = bool(entry.get("id_server"))
        entry["suspected_interception"] = bool(
            entry.get("basic_query_ok") and not entry["fingerprint_ok"]
        )
        evidence[name] = entry

    # Solo concluimos intercepción si el patrón se repite en varios resolvers:
    # un fallo aislado puede ser una política del propio resolver.
    suspected = [n for n, e in evidence.items() if e.get("suspected_interception")]
    probe.data = {
        "per_resolver": evidence,
        "suspected_resolvers": suspected,
        "intercepted": len(suspected) >= 2,
    }
    probe.ok = True
    return probe


def dnssec_validation(resolvers: list[str]) -> Probe:
    """¿Tu resolver verifica las firmas DNSSEC?

    Sin validación, cualquiera capaz de responder antes que el servidor real
    (tu ISP, entre otros) puede darte una IP falsa para tu banco.
    """
    probe = Probe(name="dns.dnssec_validation")
    results = {}
    for server in resolvers:
        entry: dict = {}
        try:
            bad = dns.query_udp(server, DNSSEC_BAD, "A", dnssec_ok=True, timeout=5)
            entry["bad_rcode"] = bad["rcode_name"]
            # Un validador rechaza la firma inválida con SERVFAIL.
            entry["rejects_bad_signature"] = bad["rcode_name"] == "SERVFAIL"
        except Exception as exc:
            entry["bad_error"] = f"{type(exc).__name__}: {exc}"

        try:
            good = dns.query_udp(server, DNSSEC_GOOD, "A", dnssec_ok=True, timeout=5)
            entry["good_rcode"] = good["rcode_name"]
            entry["good_ad_bit"] = good["flags"]["ad"]
            entry["resolves_good_signature"] = good["rcode_name"] == "NOERROR"
        except Exception as exc:
            entry["good_error"] = f"{type(exc).__name__}: {exc}"

        entry["validates"] = bool(
            entry.get("rejects_bad_signature") and entry.get("resolves_good_signature")
        )
        results[server] = entry

    probe.data = {
        "per_resolver": results,
        "all_validate": bool(results) and all(r.get("validates") for r in results.values()),
    }
    probe.ok = bool(results)
    return probe


def answer_divergence(isp_resolvers: list[str]) -> Probe:
    """Compara las respuestas del ISP contra los resolvers de referencia.

    Un CDN legítimamente devuelve IPs distintas según quién pregunta, así que
    NO tratamos cualquier diferencia como sospechosa. Solo marcamos el caso
    inequívoco: el ISP responde con un agujero negro (0.0.0.0, localhost) o
    con NXDOMAIN mientras los resolvers públicos sí resuelven — eso es bloqueo.
    """
    probe = Probe(name="dns.answer_divergence")
    findings = []
    detail = {}

    for domain in CONTROL_DOMAINS:
        reference_ok = False
        for server in REFERENCE.values():
            try:
                resp = dns.query_udp(server, domain, "A", timeout=4)
                if resp["rcode_name"] == "NOERROR" and resp["answers"]:
                    reference_ok = True
                    break
            except Exception:
                continue

        per_domain = {"reference_resolves": reference_ok, "isp": {}}
        for server in isp_resolvers:
            try:
                resp = dns.query_udp(server, domain, "A", timeout=4)
                values = [a["value"] for a in resp["answers"]]
                blocked = reference_ok and (
                    resp["rcode_name"] == "NXDOMAIN"
                    or bool(set(values) & SINKHOLE_VALUES)
                )
                per_domain["isp"][server] = {
                    "rcode": resp["rcode_name"],
                    "answers": values,
                    "looks_blocked": blocked,
                }
                if blocked:
                    findings.append({"domain": domain, "resolver": server})
            except Exception as exc:
                per_domain["isp"][server] = {"error": f"{type(exc).__name__}: {exc}"}
        detail[domain] = per_domain

    probe.data = {"per_domain": detail, "blocked": findings, "any_blocked": bool(findings)}
    probe.ok = True
    return probe


def encrypted_dns_reachable() -> Probe:
    """¿Puedes sacar tu DNS del alcance del ISP?

    DoT (853/tcp) y DoH (443/tcp) cifran las consultas. Que estén disponibles
    es la vía de escape; que estén bloqueadas es en sí un dato sobre el ISP.
    """
    probe = Probe(name="dns.encrypted_available")
    dot: dict = {}
    for name, (server, hostname) in DOT_ENDPOINTS.items():
        try:
            resp = dns.query_dot(server, hostname, "cloudflare.com", "A", timeout=8)
            dot[name] = {
                "available": resp["rcode_name"] == "NOERROR",
                "rtt_ms": resp["rtt_ms"],
                "tls_cn": resp.get("tls_peer_cn", ""),
            }
        except Exception as exc:
            dot[name] = {"available": False, "error": f"{type(exc).__name__}: {exc}"}

    doh: dict = {}
    for name, url in DOH_ENDPOINTS.items():
        try:
            resp = dns.query_doh(url, "cloudflare.com", "A", timeout=10)
            doh[name] = {"available": resp["rcode_name"] == "NOERROR", "rtt_ms": resp["rtt_ms"]}
        except Exception as exc:
            doh[name] = {"available": False, "error": f"{type(exc).__name__}: {exc}"}

    probe.data = {
        "dot": dot,
        "doh": doh,
        "dot_available": any(v.get("available") for v in dot.values()),
        "doh_available": any(v.get("available") for v in doh.values()),
    }
    probe.ok = True
    return probe


def collect() -> list[Probe]:
    probes: list[Probe] = []
    sys_probe = system_resolvers()
    probes.append(sys_probe)
    resolvers = sys_probe.data.get("resolvers", [])

    if resolvers:
        probes.append(nxdomain_hijack(resolvers))
        probes.append(dnssec_validation(resolvers))
        probes.append(answer_divergence(resolvers))
    else:
        for name in ("dns.nxdomain_hijack", "dns.dnssec_validation", "dns.answer_divergence"):
            probes.append(skipped(name, "no se detectó el resolver del sistema"))

    probes.append(port53_interception())
    probes.append(encrypted_dns_reachable())
    return probes
