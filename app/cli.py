"""Modo línea de comandos: analiza capturas sin levantar la web.

Uso (PowerShell):
    python -m app.cli captura.pcap
    python -m app.cli capturas\\*.pcap --no-llm
    python -m app.cli capturas\\*.pcap --json --out resultados.json
    python -m app.cli captura.pcap --fail-on media

Hace el mismo análisis que la web: métricas, reglas e informe (con el LLM si
hay clave en el .env, o por reglas con --no-llm). Los archivos no se modifican
ni se borran: son del usuario, no subidas temporales.

Códigos de salida: 0 si todo salió bien; 1 si se pidió --fail-on y alguna regla
marcó un hallazgo de esa severidad o mayor; 2 si algún archivo no se pudo leer.
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
import textwrap
from pathlib import Path

from app.analysis import MAX_PACKETS, analyze_file
from app.config import Settings
from app.llm_report import _fmt_bytes, _fmt_num, clean_text, generate_report
from app.parser import CaptureFormatError

SEVERITY_RANK = {"baja": 1, "media": 2, "alta": 3}
TOP_LINES = 5
WIDTH = 100
EXIT_OK, EXIT_FINDINGS, EXIT_READ_ERROR = 0, 1, 2


def _thousands(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def _pct(x: float) -> str:
    return f"{x:.1f}".replace(".", ",")


def _wrap(text: str, indent: str) -> str:
    # Los nombres vienen de la captura (o del LLM que los repite): sin caracteres de control,
    # una secuencia de escape no puede alterar la terminal.
    return textwrap.fill(clean_text(text, 10_000), WIDTH, initial_indent=indent, subsequent_indent=indent)


def rule_findings(result: dict) -> list[dict]:
    """Hallazgos de todas las reglas (DNS y TCP), de mayor a menor severidad."""
    findings = result.get("dns_findings", []) + result.get("scan_findings", [])
    return sorted(findings, key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))


def format_text(result: dict) -> str:
    cap = result["capture"]
    out = [f"== {clean_text(result['file']['name'], 200)} ({(result['file']['format'] or '?').upper()}, {_fmt_bytes(result['file']['size_bytes'])}) =="]
    span = f"{cap['start'][:19].replace('T', ' ')} a {cap['end'][11:19]} UTC" if cap["start"] and cap["end"] else "sin fechas"
    out.append(
        f"{_thousands(cap['packets'])} paquetes · {_fmt_bytes(cap['bytes'])} · {_fmt_num(cap['duration_seconds'])} s · {span}"
    )
    if result.get("partial"):
        out.append("Aviso: se alcanzó el tope de paquetes por análisis; las métricas son parciales.")

    if result["protocols"]:
        out.append(
            "Protocolos: " + " · ".join(f"{p['protocol']} {_pct(p['percent_packets'])} %" for p in result["protocols"][:TOP_LINES])
        )
    if result["top_ips"]:
        out.append("Top IP por bytes:")
        out += [f"  {t['ip']:<40} {_fmt_bytes(t['bytes_total']):>10}" for t in result["top_ips"][:TOP_LINES]]

    dns = result["dns"]
    out.append(
        f"DNS: {_thousands(dns['queries'])} consultas · {_thousands(dns['nxdomain'])} NXDOMAIN · "
        f"{_thousands(dns['unique_names'])} nombres únicos"
    )
    tls = result.get("tls", {})
    if tls.get("client_hellos"):
        sites = ", ".join(f"{clean_text(t['name'])} ({t['count']})" for t in tls["top_sni"][:TOP_LINES]) or "ninguno con nombre"
        out.append(f"TLS: {_thousands(tls['client_hellos'])} saludos · sitios: {sites}")
    peaks = result["traffic"]["peaks"]
    if peaks:
        p = peaks[0]
        out.append(f"Pico: segundo {p['second']} con {_fmt_bytes(p['bytes'])} ({_fmt_num(p['ratio_to_avg'])} veces el promedio)")

    findings = rule_findings(result)
    out.append("")
    out.append(f"Hallazgos de las reglas ({len(findings)}):" if findings else "Las reglas no marcaron hallazgos.")
    out += [f"  [{f['severity'].upper():<5}] {clean_text(f['title'], 200)}" for f in findings]
    if result.get("scan_partial"):
        out.append("  Aviso: hubo más intentos de conexión de los que se siguen; las reglas de TCP vieron solo los primeros.")

    report = result.get("report")
    if report:
        source = f"LLM · {report['model']}" if report["source"] == "llm" else "basado en reglas"
        out += ["", f"Informe ({source}):", _wrap(report["resumen"], "  ")]
        for h in report["hallazgos"]:
            out.append(_wrap(f"- [{h['severidad']}] {h['titulo']}", "  "))
            out.append(_wrap(f"Evidencia: {h['evidencia']}", "      "))
            out.append(_wrap(f"Próximo paso: {h['proximo_paso']}", "      "))
        out.append(_wrap(f"Limitaciones: {report['limitaciones']}", "  "))
        for note in (report.get("warning"), report.get("error")):
            if note:
                out.append(_wrap(f"Nota: {note}", "  "))
    return "\n".join(out)


def _has_wildcard(pattern: str) -> bool:
    return any(ch in pattern for ch in "*?[")


def expand_paths(patterns: list[str]) -> list[str]:
    """Expande comodines: PowerShell no los expande al llamar a un programa externo."""
    paths: list[str] = []
    for pattern in patterns:
        matches = sorted(glob.glob(pattern)) if _has_wildcard(pattern) else []
        paths += matches or [pattern]
    return paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Analiza capturas .pcap/.pcapng: métricas, reglas de DNS y TCP, e informe en castellano.",
    )
    parser.add_argument("captures", nargs="+", help="archivos .pcap o .pcapng (acepta comodines, por ejemplo capturas\\*.pcap)")
    parser.add_argument(
        "--json",
        action="store_true",
        help="resultado completo en JSON: un objeto si se pasó un solo archivo sin comodines; si no, una lista",
    )
    parser.add_argument("--out", metavar="ARCHIVO", help="escribir la salida en este archivo (UTF-8) en lugar de la pantalla")
    parser.add_argument("--no-llm", action="store_true", help="no llamar al LLM: informe basado en reglas")
    parser.add_argument(
        "--fail-on",
        choices=list(SEVERITY_RANK),
        help="salir con código 1 si alguna regla marca un hallazgo de esta severidad o mayor",
    )
    parser.add_argument("--max-packets", type=int, default=MAX_PACKETS, help=f"tope de paquetes por archivo (por defecto {MAX_PACKETS:,})")
    return parser


def main(argv: list[str] | None = None, settings: Settings | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # una consola en cp1252 no rompe con caracteres raros
        except (AttributeError, ValueError):
            pass
    settings = settings or Settings()
    skip_llm = "Se pidió --no-llm: se muestra el informe basado en reglas." if args.no_llm else None

    # Un objeto solo si se pidió un archivo puntual: con comodines siempre es una lista,
    # aunque encuentren uno solo, para que un script sepa qué forma va a recibir.
    single = len(args.captures) == 1 and not _has_wildcard(args.captures[0])
    texts: list[str] = []
    exit_code = EXIT_OK
    results: list[dict] = []
    for raw in expand_paths(args.captures):
        path = Path(raw)
        print(f"Analizando {path} ...", file=sys.stderr)
        try:
            if not path.is_file():
                raise FileNotFoundError("no existe o no es un archivo")
            result = analyze_file(path, path.name, max_packets=args.max_packets)
        except (OSError, CaptureFormatError) as exc:
            print(f"Error con {path}: {exc}", file=sys.stderr)
            exit_code = EXIT_READ_ERROR
            continue
        result["report"] = generate_report(result, settings, skip_llm_reason=skip_llm)
        results.append(result)
        if args.fail_on and exit_code == EXIT_OK:
            threshold = SEVERITY_RANK[args.fail_on]
            if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in rule_findings(result)):
                exit_code = EXIT_FINDINGS
        if not args.json:
            text = format_text(result) + "\n"
            if args.out:
                texts.append(text)
            else:
                print(text)

    if args.json:
        if single:
            payload = results[0] if results else None
        else:
            payload = results
        # Por pantalla, solo ASCII: si PowerShell redirige la salida a un archivo la vuelve a
        # codificar con la página de códigos de la consola, y los acentos llegarían rotos.
        texts = [] if payload is None else [json.dumps(payload, ensure_ascii=not args.out, indent=2)]
        if not args.out:
            print(*texts)
    if args.out and texts:
        Path(args.out).write_text("\n".join(texts) + "\n", encoding="utf-8")
        print(f"Resultado guardado en {args.out}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
