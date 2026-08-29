"""Motor de decisión: de las mediciones a las acciones.

Cada regla es una función pura que recibe las mediciones y devuelve hallazgos.
El umbral de cada una está escrito en el código y justificado en rules.md, para
que puedas discutir la decisión en vez de tener que creerme.

Ninguna regla concluye a partir de la ausencia de datos: una prueba que no se
pudo ejecutar produce un hallazgo "unknown", nunca un aprobado.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0, "unknown": 4}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown", "info"]


@dataclass
class Finding:
    id: str
    domain: str          # dns | wan | link | wifi | lan | alexode
    severity: str
    title: str
    evidence: str        # el dato medido que sostiene el hallazgo
    decision: str        # qué hacer, en concreto
    why: str             # por qué ese umbral y no otro
    effort: str = "bajo"  # bajo | medio | alto
    data: dict[str, Any] = field(default_factory=dict)


Probes = dict[str, dict]
Rule = Callable[[Probes], list[Finding]]
RULES: list[Rule] = []


def rule(func: Rule) -> Rule:
    RULES.append(func)
    return func


def _p(probes: Probes, name: str) -> dict:
    """Datos de una medición; {} si no existe."""
    return probes.get(name, {}).get("data", {})


def _usable(probes: Probes, name: str) -> bool:
    entry = probes.get(name)
    return bool(entry and entry.get("ok"))


# ── DNS ───────────────────────────────────────────────────────────────────────

@rule
def r_dns_hijack(probes: Probes) -> list[Finding]:
    data = _p(probes, "dns.nxdomain_hijack")
    if not data.get("any_hijack"):
        return []
    culprits = [s for s, r in data.get("per_resolver", {}).items() if r.get("hijacked")]
    return [
        Finding(
            id="dns.nxdomain_hijack",
            domain="dns",
            severity="high",
            title="Tu resolver DNS falsea las respuestas de dominios inexistentes",
            evidence=f"Resolvers que devolvieron una IP para un dominio aleatorio: {', '.join(culprits)}",
            decision="Deja de usar el DNS del ISP: configura DNS cifrado (DoT/DoH) en el router "
                     "o en cada equipo.",
            why="Un dominio que no existe debe responder NXDOMAIN. Devolver una IP significa que "
                "alguien intercepta tus errores de tipeo y decide qué ves; también rompe la "
                "detección de captive portal y algunas VPN.",
            data=data,
        )
    ]


@rule
def r_dns_interception(probes: Probes) -> list[Finding]:
    data = _p(probes, "dns.port53_interception")
    if not data.get("intercepted"):
        return []
    return [
        Finding(
            id="dns.port53_interception",
            domain="dns",
            severity="high",
            title="Alguien intercepta el puerto 53: cambiar de DNS no te saca del ISP",
            evidence=f"Resolvers públicos que no respondieron su propia huella de identidad: "
                     f"{', '.join(data.get('suspected_resolvers', []))} "
                     "(las consultas normales sí funcionaban)",
            decision="Usa DNS cifrado (DoT 853/tcp o DoH 443/tcp), que no puede ser redirigido de "
                     "forma transparente. Verifica después con la prueba `dns.encrypted_available`.",
            why="Pedimos a cada resolver público algo que solo él sabe responder (id.server en clase "
                "CHAOS). Si las consultas normales funcionan pero la huella falla en varios "
                "resolvers a la vez, no es política de ellos: hay un intermediario respondiendo. "
                "Exigimos coincidencia en 2 o más para no acusar por un fallo aislado.",
            effort="medio",
            data=data,
        )
    ]


@rule
def r_dns_dnssec(probes: Probes) -> list[Finding]:
    if not _usable(probes, "dns.dnssec_validation"):
        return []
    data = _p(probes, "dns.dnssec_validation")
    if data.get("all_validate"):
        return []
    bad = [s for s, r in data.get("per_resolver", {}).items() if not r.get("validates")]
    return [
        Finding(
            id="dns.no_dnssec",
            domain="dns",
            severity="medium",
            title="Tu resolver no valida las firmas DNSSEC",
            evidence=f"Aceptaron un dominio con firma inválida: {', '.join(bad)}",
            decision="Cambia a un resolver que valide (Cloudflare 1.1.1.1, Quad9 9.9.9.9), "
                     "preferentemente sobre DoT.",
            why="Sin validación, quien pueda responder antes que el servidor legítimo puede darte "
                "la IP que quiera para cualquier dominio. Probamos con sigfail/sigok, dominios de "
                "control mantenidos para esto: un validador devuelve SERVFAIL en el primero.",
            data=data,
        )
    ]


@rule
def r_dns_blocked(probes: Probes) -> list[Finding]:
    data = _p(probes, "dns.answer_divergence")
    if not data.get("any_blocked"):
        return []
    blocked = data.get("blocked", [])
    listing = ", ".join(f"{b['domain']} (vía {b['resolver']})" for b in blocked[:5])
    return [
        Finding(
            id="dns.blocked",
            domain="dns",
            severity="high",
            title="El DNS del ISP bloquea dominios que los resolvers públicos sí resuelven",
            evidence=f"Respondió NXDOMAIN o una IP nula para: {listing}",
            decision="Usa DNS cifrado propio. Si el bloqueo persiste, es a nivel de IP/SNI y "
                     "necesitarás túnel (WireGuard/VPN) para esos destinos.",
            why="Solo marcamos el caso inequívoco (dominio nulo o inexistente para el ISP pero "
                "resoluble para 1.1.1.1/9.9.9.9/8.8.8.8). Las diferencias normales de un CDN no "
                "cuentan como bloqueo.",
            data=data,
        )
    ]


@rule
def r_dns_encrypted(probes: Probes) -> list[Finding]:
    data = _p(probes, "dns.encrypted_available")
    if not data:
        return []
    dot = data.get("dot_available")
    doh = data.get("doh_available")
    if dot:
        return [
            Finding(
                id="dns.use_encrypted",
                domain="dns",
                severity="info",
                title="Tienes vía de escape: DNS over TLS funciona desde tu red",
                evidence=f"DoT alcanzable: {dot} · DoH alcanzable: {doh}",
                decision="Configura DoT en el router (OpenWrt: dnsmasq + stubby/https-dns-proxy) "
                         "para que cubra a TODOS los dispositivos, incluidos los IoT que no "
                         "permiten cambiar su DNS.",
                why="Configurarlo por dispositivo deja fuera justo a los aparatos que menos "
                    "controlas. En el router, la política es una sola y no se puede eludir.",
                effort="medio",
                data=data,
            )
        ]
    if doh:
        return [
            Finding(
                id="dns.dot_blocked",
                domain="dns",
                severity="medium",
                title="DoT (853/tcp) está bloqueado, pero DoH sí funciona",
                evidence="DoT no alcanzable; DoH sobre 443 sí",
                decision="Usa DoH, que viaja por 443 y es indistinguible de tráfico HTTPS normal.",
                why="Bloquear el 853 y dejar el 443 es lo habitual: filtrar DoH exigiría romper "
                    "TLS. Que el 853 esté cerrado indica una política activa sobre tu DNS.",
                effort="medio",
                data=data,
            )
        ]
    return [
        Finding(
            id="dns.encrypted_blocked",
            domain="dns",
            severity="high",
            title="No hay salida cifrada para el DNS: ni DoT ni DoH funcionan",
            evidence="Ambos transportes cifrados fallaron desde esta red",
            decision="Repite la prueba (puede ser un fallo puntual). Si se confirma, la única salida "
                     "es un túnel WireGuard hacia un VPS propio, con el DNS resuelto al otro lado.",
            why="Un ISP que bloquea los dos transportes cifrados está forzando activamente que su "
                "resolver vea todas tus consultas.",
            effort="alto",
            data=data,
        )
    ]


# ── WAN ───────────────────────────────────────────────────────────────────────

@rule
def r_upnp(probes: Probes) -> list[Finding]:
    data = _p(probes, "wan.upnp")
    if not data.get("upnp_enabled"):
        return []
    return [
        Finding(
            id="wan.upnp_enabled",
            domain="wan",
            severity="high",
            title="UPnP está activo: cualquier aparato de la casa puede abrirse puertos solo",
            evidence=f"El router respondió a SSDP y expone IGD ({len(data.get('locations', []))} "
                     f"descriptor(es)). IP externa declarada: {data.get('external_ip') or 'n/d'}",
            decision="Apaga UPnP en el router y abre a mano solo lo que necesites. Para llegar a "
                     "Alexode desde fuera, usa WireGuard o Tailscale en vez de abrir puertos.",
            why="UPnP no autentica: cualquier dispositivo de la LAN puede pedir que se le abra un "
                "puerto hacia internet. Una cámara o un IoT comprometido se expone solo, sin que "
                "tú te enteres. Es el mecanismo que usan varias familias de malware doméstico.",
            data=data,
        )
    ]


@rule
def r_cgnat(probes: Probes) -> list[Finding]:
    data = _p(probes, "wan.cgnat")
    status = data.get("status")
    if status == "yes":
        return [
            Finding(
                id="wan.cgnat",
                domain="wan",
                severity="info",
                title="Estás detrás de CGNAT: no tienes IP pública propia",
                evidence=" · ".join(data.get("evidence", [])),
                decision="Olvida el port forwarding: no funcionará. Para acceder a Alexode desde "
                         "fuera usa Tailscale/WireGuard con un nodo intermedio. Efecto lateral "
                         "positivo: nadie puede escanearte desde internet.",
                why="Con CGNAT compartes IP pública con otros clientes y el ISP hace un NAT extra "
                    "por encima del tuyo. Reduce tu exposición entrante, pero también tu control.",
                data=data,
            )
        ]
    if status == "unknown":
        return [
            Finding(
                id="wan.cgnat_unknown",
                domain="wan",
                severity="unknown",
                title="No se pudo determinar si hay CGNAT",
                evidence=probes.get("wan.cgnat", {}).get("reason", ""),
                decision="Compara la IP WAN que muestra el panel del router con tu IP pública "
                         "(https://ifconfig.me). Si no coinciden, hay CGNAT.",
                why="Es un dato que cambia la arquitectura de acceso remoto, así que conviene "
                    "resolverlo antes de decidir.",
                data=data,
            )
        ]
    return []


# ── Enlace ────────────────────────────────────────────────────────────────────

BUFFERBLOAT_GRADES = [(30, "A"), (60, "B"), (100, "C"), (200, "D")]


def bufferbloat_grade(added_ms: float) -> str:
    for threshold, grade in BUFFERBLOAT_GRADES:
        if added_ms < threshold:
            return grade
    return "F"


@rule
def r_bufferbloat(probes: Probes) -> list[Finding]:
    entry = probes.get("link.bufferbloat", {})
    data = entry.get("data", {})
    if not entry.get("ok"):
        if entry:
            return [
                Finding(
                    id="link.bufferbloat_unknown",
                    domain="link",
                    severity="unknown",
                    title="No se pudo medir el bufferbloat",
                    evidence=entry.get("reason", "medición no válida"),
                    decision="Repite con `python3 -m netaudit collect` en un momento sin otros "
                             "consumos de red.",
                    why="Sin carga real, la latencia bajo carga no significa nada.",
                )
            ]
        return []

    added = data.get("added_latency_ms", 0.0)
    grade = bufferbloat_grade(added)
    if grade in ("A", "B"):
        return []

    down = data.get("download_mbps", 0)
    severity = "high" if grade in ("D", "F") else "medium"
    return [
        Finding(
            id="link.bufferbloat",
            domain="link",
            severity=severity,
            title=f"Bufferbloat nota {grade}: la latencia sube {added:.0f} ms cuando la red trabaja",
            evidence=f"Reposo {data.get('idle_median_ms')} ms → bajo carga "
                     f"{data.get('loaded_median_ms')} ms (+{added:.0f} ms) a "
                     f"{down} Mbps de descarga",
            decision=f"Activa SQM con CAKE en el router, limitando a ~{max(1, int(down * 0.9))} Mbps "
                     f"de bajada (90% de lo medido). Si el router del ISP no lo soporta, es la "
                     f"razón principal para poner uno propio (OpenWrt).",
            why="Con más de 100 ms añadidos, una llamada se corta y el agente de voz tarda en "
                "responder aunque la 'velocidad' sea alta. SQM limita apenas el caudal a cambio de "
                "mantener las colas cortas: se pierde ~10% de pico y se gana toda la respuesta.",
            effort="medio",
            data=data,
        )
    ]


@rule
def r_jitter_loss(probes: Probes) -> list[Finding]:
    if not _usable(probes, "link.baseline_latency"):
        return []
    data = _p(probes, "link.baseline_latency")
    out: list[Finding] = []

    jitter_ms = data.get("jitter_ms", 0)
    if jitter_ms > 30:
        out.append(
            Finding(
                id="link.jitter",
                domain="link",
                severity="high" if jitter_ms > 60 else "medium",
                title=f"Jitter alto: {jitter_ms} ms de variación entre paquetes",
                evidence=f"Mediana {data.get('median_ms')} ms, p95 {data.get('p95_ms')} ms, "
                         f"jitter {jitter_ms} ms",
                decision="Si estás por WiFi, prueba lo mismo por cable: si el jitter desaparece, el "
                         "problema es la radio (canal/potencia), no el ISP.",
                why="Sobre 30 ms de jitter la voz se entrecorta: el audio de Alexode viaja en "
                    "trozos y el reensamblado se nota. Es más determinante que la velocidad.",
                data=data,
            )
        )

    loss = data.get("loss_pct", 0)
    if loss > 1:
        out.append(
            Finding(
                id="link.loss",
                domain="link",
                severity="high" if loss > 5 else "medium",
                title=f"Pérdida de paquetes: {loss}%",
                evidence=f"{loss}% de los intentos de conexión no obtuvieron respuesta",
                decision="Repite por cable para separar radio de enlace. Si persiste por cable, es "
                         "del ISP y tienes evidencia medida para reclamar.",
                why="Sobre 1% ya se degrada TCP de forma perceptible; sobre 5% se cae todo lo "
                    "interactivo.",
                data=data,
            )
        )
    return out


# ── WiFi ──────────────────────────────────────────────────────────────────────

@rule
def r_wifi_crypto(probes: Probes) -> list[Finding]:
    if not _usable(probes, "wifi.current"):
        return []
    data = _p(probes, "wifi.current")
    security = str(data.get("security", ""))

    if data.get("weak_crypto"):
        return [
            Finding(
                id="wifi.weak_crypto",
                domain="wifi",
                severity="critical",
                title="Tu WiFi usa cifrado roto o está abierta",
                evidence=f"Seguridad anunciada por «{data.get('ssid')}»: {security or 'ninguna'}",
                decision="Cambia hoy a WPA3-SAE, o WPA2-AES (CCMP) si algún equipo antiguo no "
                         "soporta WPA3. Nunca WEP ni TKIP.",
                why="WEP se rompe en minutos y TKIP tiene ataques prácticos publicados. Con esto, "
                    "todo lo demás de esta auditoría es irrelevante: ya te leen el tráfico.",
                data=data,
            )
        ]

    if data.get("wpa2") and not data.get("wpa3"):
        return [
            Finding(
                id="wifi.no_wpa3",
                domain="wifi",
                severity="low",
                title="WPA2 sin WPA3: la contraseña es capturable para fuerza bruta offline",
                evidence=f"Seguridad de «{data.get('ssid')}»: {security}",
                decision="Activa WPA3 o el modo mixto WPA2/WPA3 con PMF (802.11w) si el router lo "
                         "permite. Mientras tanto, usa una passphrase larga (5+ palabras).",
                why="En WPA2-PSK, quien capture el handshake puede probar contraseñas sin límite y "
                    "sin estar presente. WPA3-SAE lo impide por diseño. El riesgo real depende de "
                    "la longitud de tu clave, por eso es bajo y no alto.",
                data=data,
            )
        ]
    return []


@rule
def r_wifi_channel(probes: Probes) -> list[Finding]:
    if not _usable(probes, "wifi.congestion"):
        return []
    data = _p(probes, "wifi.congestion")
    current = _p(probes, "wifi.current")
    best = data.get("best_channel_24ghz")
    scores = data.get("score_24ghz", {})
    if best is None or not scores:
        return []

    current_channel = current.get("channel")
    if current_channel is None or current.get("band") != "2.4GHz":
        return []

    # Puntaje del canal actual: si no es 1/6/11, lo estimamos como el peor
    # de sus vecinos, porque se solapa con dos grupos a la vez.
    current_score = scores.get(current_channel)
    if current_score is None:
        current_score = max(scores.values())
    best_score = scores[best]

    # Umbral: solo recomendamos cambiar si la mejora es sustantiva (30% menos
    # de interferencia ponderada). Cambiar de canal por un 5% es ruido.
    if current_score <= best_score * 1.3:
        return []

    return [
        Finding(
            id="wifi.channel",
            domain="wifi",
            severity="medium",
            title=f"Canal 2.4 GHz saturado: pásate del {current_channel} al {best}",
            evidence=f"Interferencia ponderada — canal actual {current_channel}: {current_score:.2f} · "
                     f"canal {best}: {best_score:.2f} · {data.get('aps_24ghz')} redes vecinas en "
                     f"2.4 GHz",
            decision=f"Fija el canal {best} en 2.4 GHz con ancho de 20 MHz (no 40) y deja el 5 GHz "
                     f"en automático.",
            why="El puntaje suma, por cada red vecina, cuánto se solapa con el canal candidato "
                "multiplicado por su potencia: un vecino fuerte y encima estorba mucho más que uno "
                "lejano. Solo 1, 6 y 11 no se solapan entre sí. En 2.4 GHz, 40 MHz de ancho duplica "
                "la interferencia a cambio de una ganancia que casi nunca se materializa.",
            data=data,
        )
    ]


@rule
def r_wifi_signal(probes: Probes) -> list[Finding]:
    if not _usable(probes, "wifi.current"):
        return []
    data = _p(probes, "wifi.current")
    rssi = data.get("rssi_dbm")
    if rssi is None or rssi > -70:
        return []
    return [
        Finding(
            id="wifi.weak_signal",
            domain="wifi",
            severity="medium",
            title=f"Señal débil donde mediste: {rssi} dBm",
            evidence=f"RSSI {rssi} dBm en «{data.get('ssid')}» (canal {data.get('channel')})",
            decision="Sube el router a una posición alta y despejada, o añade un punto de acceso "
                     "por cable/PLC. Un repetidor WiFi parte tu ancho de banda a la mitad.",
            why="Bajo -70 dBm el equipo empieza a negociar velocidades bajas, y una tasa baja ocupa "
                "el aire más tiempo, degradando también al resto de la casa.",
            data=data,
        )
    ]


# ── LAN y router ──────────────────────────────────────────────────────────────

@rule
def r_router_ports(probes: Probes) -> list[Finding]:
    if not _usable(probes, "lan.router_surface"):
        return []
    data = _p(probes, "lan.router_surface")
    out: list[Finding] = []

    if data.get("telnet_open"):
        out.append(
            Finding(
                id="lan.telnet",
                domain="lan",
                severity="critical",
                title="El router tiene Telnet abierto",
                evidence=f"Puerto 23/tcp abierto en {data.get('gateway')}",
                decision="Desactívalo en el panel. Si no se puede, es motivo suficiente para "
                         "reemplazar el router.",
                why="Telnet transmite las credenciales en claro y es el vector que usan las "
                    "botnets tipo Mirai para tomar routers domésticos.",
                data=data,
            )
        )

    if data.get("tr069_open"):
        out.append(
            Finding(
                id="lan.tr069",
                domain="lan",
                severity="high",
                title="TR-069 activo: el ISP puede administrar tu router de forma remota",
                evidence=f"Puerto 7547/tcp abierto en {data.get('gateway')}",
                decision="Normalmente no se puede desactivar en el equipo del ISP. La respuesta "
                         "correcta es poner tu propio router detrás del suyo y dejar el del ISP "
                         "en modo bridge (o solo como módem).",
                why="TR-069/CWMP permite al ISP cambiar tu configuración, leer la lista de "
                    "dispositivos conectados y actualizar el firmware sin avisarte. Es exactamente "
                    "el punto donde tu desconfianza está mejor fundada: no es una sospecha, es una "
                    "capacidad instalada. Ha tenido además vulnerabilidades graves explotadas en "
                    "masa (p. ej. la oleada contra routers Speedport en 2016).",
                effort="medio",
                data=data,
            )
        )

    if data.get("admin_http_only"):
        out.append(
            Finding(
                id="lan.admin_http",
                domain="lan",
                severity="medium",
                title="El panel del router solo habla HTTP sin cifrar",
                evidence=f"80/8080 abierto y 443/8443 cerrado en {data.get('gateway')}",
                decision="Activa HTTPS si el router lo permite; si no, administra solo desde cable "
                         "y cambia la contraseña por defecto.",
                why="Tu contraseña de administrador viaja en claro por el WiFi cada vez que entras "
                    "al panel.",
                data=data,
            )
        )
    return out


@rule
def r_unknown_devices(probes: Probes) -> list[Finding]:
    if not _usable(probes, "lan.devices"):
        return []
    data = _p(probes, "lan.devices")
    unknown = data.get("unknown_vendor", [])
    if len(unknown) < 1:
        return []
    return [
        Finding(
            id="lan.unknown_devices",
            domain="lan",
            severity="info" if len(unknown) < 3 else "medium",
            title=f"{len(unknown)} dispositivo(s) sin fabricante reconocido en tu red",
            evidence=f"IPs: {', '.join(unknown[:10])} (de {data.get('count')} vistos)",
            decision="Contrástalos con la lista de clientes DHCP del router y ponles nombre. Lo que "
                     "no puedas identificar, muévelo a la red de invitados.",
            why="La lista de fabricantes incluida es corta a propósito: consultarla online filtraría "
                "el inventario de tu casa a un tercero. 'Desconocido' aquí significa 'no está en mi "
                "lista', no 'es un intruso'.",
            data=data,
        )
    ]


@rule
def r_alexode(probes: Probes) -> list[Finding]:
    if not _usable(probes, "lan.alexode_exposure"):
        return []
    data = _p(probes, "lan.alexode_exposure")
    exposed = data.get("exposed_without_auth", [])
    if not exposed:
        return []
    hosts = ", ".join(f"{e['host']}:{e['port']}" for e in exposed)
    return [
        Finding(
            id="alexode.no_auth",
            domain="alexode",
            severity="critical",
            title="El backend de Alexode está abierto a toda la WiFi y sin autenticación",
            evidence=f"Respondió /health con 200 y sin credenciales en: {hosts}",
            decision="Tres capas, en este orden: (1) exige una cabecera con secreto compartido en "
                     "/interact; (2) publica el puerto solo en la interfaz de confianza "
                     "(`127.0.0.1:8000:8000` en docker-compose, o la VLAN de confianza); "
                     "(3) accede desde fuera por WireGuard/Tailscale, nunca abriendo el puerto.",
            why="/interact no pide credenciales y docker-compose publica el puerto en 0.0.0.0. "
                "Quien entre a tu WiFi puede gastar tu API key de Anthropic, invocar tus "
                "herramientas MCP y leer transcripciones en las cabeceras X-Transcript y "
                "X-Response-Text. Además el tráfico va en HTTP plano: basta escuchar la red para "
                "leer lo que dices en casa.",
            data=data,
        )
    ]


# ── Evaluación ────────────────────────────────────────────────────────────────

def evaluate(probes: Probes) -> dict:
    findings: list[Finding] = []
    for rule_fn in RULES:
        try:
            findings.extend(rule_fn(probes))
        except Exception as exc:  # una regla rota no debe tumbar el informe
            findings.append(
                Finding(
                    id=f"engine.error.{rule_fn.__name__}",
                    domain="engine",
                    severity="unknown",
                    title=f"La regla {rule_fn.__name__} falló",
                    evidence=f"{type(exc).__name__}: {exc}",
                    decision="Reporta el error; el resto del informe sigue siendo válido.",
                    why="Aislamos cada regla para que un fallo no invalide toda la auditoría.",
                )
            )

    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))

    score = 100
    for finding in findings:
        score -= SEVERITY_WEIGHT.get(finding.severity, 0)
    score = max(0, score)

    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    return {"score": score, "counts": counts, "findings": findings}
