"""Cliente DNS mínimo en Python puro (UDP, TCP, DoT y DoH).

¿Por qué no usar `dig`? Porque no está garantizado en macOS ni en Termux, y
porque necesitamos controlar bits que las herramientas de alto nivel esconden:
el rcode exacto (para probar validación DNSSEC), la clase CHAOS (para
identificar qué resolver responde de verdad) y el bit AD.

Solo stdlib: socket, ssl, urllib.
"""

from __future__ import annotations

import base64
import os
import socket
import ssl
import struct
import time
import urllib.request

# Tipos de registro que nos interesan
TYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "TXT": 16, "AAAA": 28}
TYPE_NAME = {v: k for k, v in TYPE.items()}

CLASS_IN = 1
CLASS_CH = 3  # CHAOS — usada por `id.server` / `version.bind`

RCODE = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


class DNSError(Exception):
    pass


# ── Construcción ──────────────────────────────────────────────────────────────

def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if len(raw) > 63:
            raise DNSError(f"etiqueta demasiado larga: {label}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(
    qname: str,
    qtype: str = "A",
    qclass: int = CLASS_IN,
    rd: bool = True,
    dnssec_ok: bool = False,
    txid: int | None = None,
) -> tuple[int, bytes]:
    """Arma un paquete de consulta DNS. Devuelve (transaction_id, bytes)."""
    if txid is None:
        txid = struct.unpack("!H", os.urandom(2))[0]

    flags = 0x0100 if rd else 0x0000
    arcount = 1 if dnssec_ok else 0
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, arcount)

    qtype_num = TYPE.get(qtype.upper())
    if qtype_num is None:
        raise DNSError(f"tipo no soportado: {qtype}")
    question = _encode_name(qname) + struct.pack("!HH", qtype_num, qclass)

    additional = b""
    if dnssec_ok:
        # Pseudo-registro OPT (EDNS0) con el bit DO activo: así el resolver
        # sabe que queremos que valide DNSSEC.
        additional = (
            b"\x00"                       # nombre raíz
            + struct.pack("!H", 41)       # tipo OPT
            + struct.pack("!H", 4096)     # tamaño de payload UDP
            + struct.pack("!BB", 0, 0)    # rcode extendido, versión
            + struct.pack("!H", 0x8000)   # bit DO
            + struct.pack("!H", 0)        # longitud de rdata
        )

    return txid, header + question + additional


# ── Parseo ────────────────────────────────────────────────────────────────────

def _read_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Lee un nombre DNS con soporte de compresión. Devuelve (nombre, offset)."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    hops = 0

    while True:
        if offset >= len(buf):
            raise DNSError("nombre truncado")
        length = buf[offset]

        if length & 0xC0 == 0xC0:  # puntero de compresión
            if offset + 1 >= len(buf):
                raise DNSError("puntero truncado")
            pointer = struct.unpack("!H", buf[offset : offset + 2])[0] & 0x3FFF
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = pointer
            hops += 1
            if hops > 32:
                raise DNSError("bucle de compresión")
            continue

        offset += 1
        if length == 0:
            if not jumped:
                end_offset = offset
            break
        labels.append(buf[offset : offset + length].decode("latin-1"))
        offset += length

    return ".".join(labels), end_offset


def _read_rdata(buf: bytes, offset: int, rtype: int, rdlength: int) -> str:
    end = offset + rdlength
    if rtype == TYPE["A"] and rdlength == 4:
        return ".".join(str(b) for b in buf[offset:end])
    if rtype == TYPE["AAAA"] and rdlength == 16:
        parts = struct.unpack("!8H", buf[offset:end])
        return ":".join(f"{p:x}" for p in parts)
    if rtype in (TYPE["CNAME"], TYPE["NS"]):
        name, _ = _read_name(buf, offset)
        return name
    if rtype == TYPE["TXT"]:
        chunks = []
        pos = offset
        while pos < end:
            slen = buf[pos]
            pos += 1
            chunks.append(buf[pos : pos + slen].decode("latin-1"))
            pos += slen
        return "".join(chunks)
    if rtype == TYPE["SOA"]:
        mname, pos = _read_name(buf, offset)
        rname, _ = _read_name(buf, pos)
        return f"{mname} {rname}"
    return buf[offset:end].hex()


def parse_response(buf: bytes) -> dict:
    """Convierte una respuesta DNS cruda en un diccionario legible."""
    if len(buf) < 12:
        raise DNSError("respuesta demasiado corta")

    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", buf[:12])
    offset = 12

    questions = []
    for _ in range(qdcount):
        qname, offset = _read_name(buf, offset)
        qtype, qclass = struct.unpack("!HH", buf[offset : offset + 4])
        offset += 4
        questions.append({"name": qname, "type": TYPE_NAME.get(qtype, qtype), "class": qclass})

    answers = []
    for _ in range(ancount):
        name, offset = _read_name(buf, offset)
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", buf[offset : offset + 10])
        offset += 10
        value = _read_rdata(buf, offset, rtype, rdlength)
        offset += rdlength
        answers.append(
            {
                "name": name,
                "type": TYPE_NAME.get(rtype, str(rtype)),
                "class": rclass,
                "ttl": ttl,
                "value": value,
            }
        )

    rcode = flags & 0x000F
    return {
        "id": txid,
        "rcode": rcode,
        "rcode_name": RCODE.get(rcode, f"RCODE{rcode}"),
        "flags": {
            "qr": bool(flags & 0x8000),
            "aa": bool(flags & 0x0400),
            "tc": bool(flags & 0x0200),
            "rd": bool(flags & 0x0100),
            "ra": bool(flags & 0x0080),
            "ad": bool(flags & 0x0020),  # Authentic Data → el resolver validó DNSSEC
            "cd": bool(flags & 0x0010),
        },
        "questions": questions,
        "answers": answers,
    }


# ── Transportes ───────────────────────────────────────────────────────────────

def _finish(raw: bytes, txid: int, t0: float, transport: str, server: str) -> dict:
    result = parse_response(raw)
    if result["id"] != txid:
        raise DNSError("el transaction ID no coincide (posible respuesta falsificada)")
    result["rtt_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    result["transport"] = transport
    result["server"] = server
    return result


def query_udp(
    server: str,
    qname: str,
    qtype: str = "A",
    qclass: int = CLASS_IN,
    dnssec_ok: bool = False,
    timeout: float = 3.0,
    port: int = 53,
) -> dict:
    """Consulta DNS clásica, en claro. Es la que el ISP puede leer y alterar."""
    txid, packet = build_query(qname, qtype, qclass, dnssec_ok=dnssec_ok)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(packet, (server, port))
        raw, _addr = sock.recvfrom(4096)
        return _finish(raw, txid, t0, "udp", server)
    finally:
        sock.close()


def query_tcp(
    server: str,
    qname: str,
    qtype: str = "A",
    qclass: int = CLASS_IN,
    timeout: float = 5.0,
    port: int = 53,
) -> dict:
    txid, packet = build_query(qname, qtype, qclass)
    framed = struct.pack("!H", len(packet)) + packet
    t0 = time.perf_counter()
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.sendall(framed)
        raw = _read_framed(sock)
    return _finish(raw, txid, t0, "tcp", server)


def _read_framed(sock) -> bytes:
    """Lee una respuesta DNS con prefijo de longitud de 2 bytes (TCP/DoT)."""
    header = b""
    while len(header) < 2:
        chunk = sock.recv(2 - len(header))
        if not chunk:
            raise DNSError("conexión cerrada al leer la longitud")
        header += chunk
    length = struct.unpack("!H", header)[0]
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            raise DNSError("conexión cerrada al leer el cuerpo")
        body += chunk
    return body


def query_dot(
    server: str,
    hostname: str,
    qname: str,
    qtype: str = "A",
    timeout: float = 6.0,
    port: int = 853,
) -> dict:
    """DNS over TLS. Si esto funciona, el ISP no puede leer ni alterar tus
    consultas; si está bloqueado, es una señal fuerte de que quiere poder."""
    txid, packet = build_query(qname, qtype)
    framed = struct.pack("!H", len(packet)) + packet
    ctx = ssl.create_default_context()
    t0 = time.perf_counter()
    with socket.create_connection((server, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
            tls.sendall(framed)
            raw = _read_framed(tls)
    result = _finish(raw, txid, t0, "dot", server)
    result["tls_peer_cn"] = _cert_cn(cert)
    return result


def _cert_cn(cert: dict | None) -> str:
    if not cert:
        return ""
    for field in cert.get("subject", ()):  # type: ignore[union-attr]
        for key, value in field:
            if key == "commonName":
                return value
    return ""


def query_doh(
    url: str,
    qname: str,
    qtype: str = "A",
    timeout: float = 8.0,
) -> dict:
    """DNS over HTTPS (RFC 8484, application/dns-message)."""
    txid, packet = build_query(qname, qtype)
    encoded = base64.urlsafe_b64encode(packet).rstrip(b"=").decode("ascii")
    request = urllib.request.Request(
        f"{url}?dns={encoded}",
        headers={"Accept": "application/dns-message", "User-Agent": "netaudit/1.0"},
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        raw = resp.read()
    return _finish(raw, txid, t0, "doh", url)
