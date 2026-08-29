"""CLI de netaudit.

    python3 -m netaudit run            # medir, analizar y mostrar el informe
    python3 -m netaudit collect        # solo medir, guarda JSON crudo
    python3 -m netaudit analyze FICH   # analizar una medición previa
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime
from pathlib import Path

from . import collect_dns, collect_lan, collect_link, collect_wan, collect_wifi, report, rules
from .util import dumps

DEFAULT_DIR = Path("netaudit-resultados")


def _meta() -> dict:
    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "platform": f"{platform.system()} {platform.release()} · Python {platform.python_version()}",
    }


def do_collect(args: argparse.Namespace) -> dict:
    probes = []
    stages = [
        ("WiFi (radio, cifrado, canales)", lambda: collect_wifi.collect()),
        ("LAN (router, dispositivos, Alexode)", lambda: collect_lan.collect(args.alexode_port)),
        ("DNS (confianza en el ISP)", lambda: collect_dns.collect()),
        ("WAN (IP pública, CGNAT, UPnP)", lambda: collect_wan.collect()),
        ("Enlace (latencia, jitter, bufferbloat)",
         lambda: collect_link.collect(with_load=not args.no_load, load_mb=args.load_mb)),
    ]

    for label, runner in stages:
        print(f"  · {label} ...", end="", flush=True, file=sys.stderr)
        try:
            stage_probes = runner()
            probes.extend(stage_probes)
            done = sum(1 for p in stage_probes if p.ok)
            print(f" {done}/{len(stage_probes)} pruebas con datos", file=sys.stderr)
        except Exception as exc:
            print(f" ERROR ({type(exc).__name__}: {exc})", file=sys.stderr)

    return {"meta": _meta(), "probes": {p.name: p.to_dict() for p in probes}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netaudit",
        description="Auditoría de red doméstica: mide, analiza y decide con datos.",
    )
    sub = parser.add_subparsers(dest="command")

    def add_collect_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--out", type=Path, default=DEFAULT_DIR,
                        help="carpeta donde guardar el JSON crudo")
        sp.add_argument("--no-load", action="store_true",
                        help="omite las pruebas que descargan datos (útil con plan medido)")
        sp.add_argument("--load-mb", type=int, default=100,
                        help="MB a descargar en la prueba de bufferbloat (por defecto 100)")
        sp.add_argument("--alexode-port", type=int, default=8000,
                        help="puerto del backend de Alexode a comprobar")

    p_run = sub.add_parser("run", help="medir + analizar + informe (por defecto)")
    add_collect_args(p_run)
    p_run.add_argument("--html", type=Path, help="guarda además el informe en HTML")
    p_run.add_argument("--redact", action="store_true", help="oculta IPs y MACs en el informe")
    p_run.add_argument("--no-color", action="store_true")

    p_collect = sub.add_parser("collect", help="solo medir")
    add_collect_args(p_collect)

    p_analyze = sub.add_parser("analyze", help="analizar un JSON de mediciones")
    p_analyze.add_argument("file", type=Path)
    p_analyze.add_argument("--html", type=Path)
    p_analyze.add_argument("--redact", action="store_true")
    p_analyze.add_argument("--no-color", action="store_true")

    args = parser.parse_args(argv)
    command = args.command or "run"

    if command in ("run", "collect"):
        print("Midiendo tu red (1-3 minutos)...", file=sys.stderr)
        raw = do_collect(args)
        args.out.mkdir(parents=True, exist_ok=True)
        stamp = raw["meta"]["timestamp"].replace(":", "-")
        raw_path = args.out / f"medicion-{stamp}.json"
        raw_path.write_text(dumps(raw), encoding="utf-8")
        print(f"\nMediciones guardadas en {raw_path}", file=sys.stderr)
        if command == "collect":
            return 0
    else:
        raw = json.loads(args.file.read_text(encoding="utf-8"))

    result = rules.evaluate(raw["probes"])
    print(
        report.text_report(
            result, raw["meta"],
            color=not getattr(args, "no_color", False),
            redacted=getattr(args, "redact", False),
        )
    )

    html_path = getattr(args, "html", None)
    if html_path:
        html_path.write_text(html_report_safe(result, raw["meta"]), encoding="utf-8")
        print(f"Informe HTML: {html_path}", file=sys.stderr)

    # Código de salida útil para automatizar: 1 si hay algo crítico o alto.
    severe = result["counts"].get("critical", 0) + result["counts"].get("high", 0)
    return 1 if severe else 0


def html_report_safe(result: dict, meta: dict) -> str:
    return report.html_report(result, meta, redacted=True)


if __name__ == "__main__":
    raise SystemExit(main())
