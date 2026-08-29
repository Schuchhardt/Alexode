"""Presentación del informe: texto para el terminal y HTML para guardar."""

from __future__ import annotations

import html
import re
from datetime import datetime

from .rules import SEVERITY_ORDER, Finding

LABEL = {
    "critical": "CRÍTICO",
    "high": "ALTO",
    "medium": "MEDIO",
    "low": "BAJO",
    "unknown": "SIN DATO",
    "info": "INFO",
}

COLOR = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[0;36m",
    "unknown": "\033[0;35m",
    "info": "\033[0;32m",
}
RESET = "\033[0m"
BOLD = "\033[1m"

MAC_RE = re.compile(r"\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)
IP_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def redact(text: str) -> str:
    """Oculta identificadores antes de compartir el informe con alguien más."""
    text = MAC_RE.sub("··:··:··:··:··:··", text)

    def mask_ip(match: re.Match) -> str:
        first, second = match.group(1), match.group(2)
        # Las IPs privadas y los resolvers públicos conocidos no identifican tu casa.
        if first in ("10", "127", "192", "172", "1", "8", "9") :
            return match.group(0)
        return f"{first}.{second}.x.x"

    return IP_RE.sub(mask_ip, text)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def text_report(result: dict, meta: dict, color: bool = True, redacted: bool = False) -> str:
    findings: list[Finding] = result["findings"]
    score = result["score"]

    def paint(code: str, body: str) -> str:
        return f"{code}{body}{RESET}" if color else body

    lines: list[str] = []
    lines.append("")
    lines.append(paint(BOLD, "═══ AUDITORÍA DE RED DOMÉSTICA ═══"))
    lines.append(f"  Fecha       : {meta.get('timestamp', '')}")
    lines.append(f"  Equipo      : {meta.get('platform', '')}")
    lines.append(f"  Puntaje     : {score}/100  (nota {_grade(score)})")
    counts = ", ".join(
        f"{LABEL[s]}: {result['counts'][s]}" for s in SEVERITY_ORDER if s in result["counts"]
    )
    lines.append(f"  Hallazgos   : {counts or 'ninguno'}")
    lines.append("")

    if not findings:
        lines.append("  Sin hallazgos accionables. Revisa que los colectores no hayan sido omitidos.")
        return "\n".join(lines)

    lines.append(paint(BOLD, "─── ACCIONES, DE MAYOR A MENOR PRIORIDAD ───"))
    lines.append("")

    for index, finding in enumerate(findings, 1):
        tag = paint(COLOR[finding.severity], f" {LABEL[finding.severity]} ")
        lines.append(f"{index}. {tag} {paint(BOLD, finding.title)}")
        lines.append(f"     dominio  : {finding.domain} · esfuerzo: {finding.effort}")
        lines.append(f"     evidencia: {finding.evidence}")
        lines.append(f"     QUÉ HACER: {finding.decision}")
        lines.append(f"     por qué  : {finding.why}")
        lines.append("")

    body = "\n".join(lines)
    return redact(body) if redacted else body


HTML_TEMPLATE = """<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Auditoría de red — {timestamp}</title>
<style>
  :root {{ color-scheme: light dark; --bg:#faf9f7; --fg:#1a1a1a; --card:#fff; --line:#e5e2dd; --muted:#6b6862; }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg:#16150f; --fg:#efece4; --card:#1f1e17; --line:#33312a; --muted:#a09c92; }}
  }}
  body {{ margin:0; padding:2rem 1rem; background:var(--bg); color:var(--fg);
    font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; }}
  main {{ max-width: 52rem; margin: 0 auto; }}
  h1 {{ font-size:1.6rem; margin:0 0 .25rem; }}
  .meta {{ color:var(--muted); font-size:.85rem; margin-bottom:1.5rem; }}
  .score {{ font-size:3rem; font-weight:700; line-height:1; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:10px;
    padding:1rem 1.15rem; margin-bottom:.85rem; }}
  .tag {{ display:inline-block; font-size:.7rem; font-weight:700; letter-spacing:.05em;
    padding:.15rem .5rem; border-radius:4px; color:#fff; }}
  .critical{{background:#b3261e}} .high{{background:#c2410c}} .medium{{background:#a16207}}
  .low{{background:#0e7490}} .unknown{{background:#6d28d9}} .info{{background:#15803d}}
  .card h2 {{ font-size:1.05rem; margin:.5rem 0 .6rem; }}
  dl {{ margin:0; display:grid; grid-template-columns:max-content 1fr; gap:.35rem .8rem; }}
  dt {{ color:var(--muted); font-size:.78rem; text-transform:uppercase; letter-spacing:.04em; }}
  dd {{ margin:0; }}
  code {{ background:rgba(128,128,128,.15); padding:.05rem .3rem; border-radius:3px; }}
</style></head><body><main>
<h1>Auditoría de red doméstica</h1>
<div class="meta">{timestamp} · {platform}</div>
<div class="card"><div class="score">{score}<span style="font-size:1rem;color:var(--muted)">/100 · nota {grade}</span></div>
<div class="meta" style="margin:.5rem 0 0">{counts}</div></div>
{cards}
</main></body></html>
"""


def html_report(result: dict, meta: dict, redacted: bool = True) -> str:
    findings: list[Finding] = result["findings"]
    cards = []
    for index, finding in enumerate(findings, 1):
        evidence = finding.evidence
        decision = finding.decision
        why = finding.why
        if redacted:
            evidence, decision, why = redact(evidence), redact(decision), redact(why)
        cards.append(
            f"""<div class="card">
<span class="tag {finding.severity}">{LABEL[finding.severity]}</span>
<h2>{index}. {html.escape(finding.title)}</h2>
<dl>
<dt>Evidencia</dt><dd>{html.escape(evidence)}</dd>
<dt>Qué hacer</dt><dd>{html.escape(decision)}</dd>
<dt>Por qué</dt><dd>{html.escape(why)}</dd>
<dt>Esfuerzo</dt><dd>{html.escape(finding.effort)}</dd>
</dl></div>"""
        )

    counts = " · ".join(
        f"{LABEL[s]}: {result['counts'][s]}" for s in SEVERITY_ORDER if s in result["counts"]
    )
    return HTML_TEMPLATE.format(
        timestamp=html.escape(meta.get("timestamp", datetime.now().isoformat(timespec="seconds"))),
        platform=html.escape(meta.get("platform", "")),
        score=result["score"],
        grade=_grade(result["score"]),
        counts=html.escape(counts or "sin hallazgos"),
        cards="\n".join(cards) or "<div class='card'>Sin hallazgos accionables.</div>",
    )
