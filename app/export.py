"""Informe descargable en Markdown.

El servidor no guarda nada después del análisis: la página del informe trae este Markdown
(y el resultado en JSON) y el navegador arma el archivo. Todo lo que viene de la captura o
del LLM se escapa, así un nombre de dominio no puede romper una tabla ni meter HTML.
"""

from __future__ import annotations

import re

from app.llm_report import _evidence_text, _fmt_bytes, _fmt_num, _rule_findings, clean_text

TOP_ROWS = 10
# Caracteres que en Markdown cambian el formato, arman enlaces o HTML, o cortan una celda.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#])")
# GitHub y otros visores convierten en enlace un http://… o www.… suelto; escapar el ":" o el "."
# lo impide. Una dirección de correo se enlaza igual (mailto:), no hay escape que lo evite.
_AUTOLINK_SCHEME = re.compile(r":(?=//)")
_AUTOLINK_WWW = re.compile(r"\b(www)\.", re.IGNORECASE)


def esc(value, max_len: int = 2_000) -> str:
    """Texto seguro para Markdown: una línea, sin caracteres de control, especiales escapados."""
    text = clean_text(" ".join(str(value).split()), max_len)
    text = _MD_SPECIAL.sub(r"\\\1", text)
    text = _AUTOLINK_SCHEME.sub(r"\\:", text)
    return _AUTOLINK_WWW.sub(r"\1\\.", text)


def code(value, max_len: int = 200) -> str:
    """Nombre o dirección como código: se muestra tal cual, sin enlaces ni formato."""
    text = clean_text(value, max_len).replace("`", "'").replace("|", "\\|")
    return f"`{text}`"


def _thousands(n) -> str:
    return f"{int(n or 0):,}".replace(",", ".")


def _pct(x) -> str:
    return f"{float(x or 0):.1f}".replace(".", ",")


def _table(headers: list[str], rows: list[list[str]], empty: str) -> list[str]:
    if not rows:
        return [f"_{empty}_"]
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(row) + " |" for row in rows]
    return out


def export_filename(display_name: str, extension: str) -> str:
    """informe-<nombre de la captura>.<ext>, con solo caracteres seguros para cualquier sistema."""
    stem = re.sub(r"\.(pcapng|pcap|cap)$", "", display_name or "", flags=re.IGNORECASE)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-.")[:60] or "captura"
    return f"informe-{stem}.{extension}"


def to_markdown(result: dict) -> str:
    cap = result["capture"]
    file = result["file"]
    out = [f"# Informe de {esc(file['name'], 200)}", ""]
    if result.get("example"):
        out += ["> Captura sintética de ejemplo: no contiene tráfico real.", ""]
    out.append(f"- **Archivo:** {esc(file['name'], 200)} ({(file['format'] or '?').upper()}, {_fmt_bytes(file['size_bytes'])})")
    out.append(
        f"- **Tráfico:** {_thousands(cap['packets'])} paquetes · {_fmt_bytes(cap['bytes'])} · "
        f"{_fmt_num(cap['duration_seconds'])} s"
    )
    if cap["start"] and cap["end"]:
        out.append(f"- **Período:** {cap['start'][:19].replace('T', ' ')} a {cap['end'][:19].replace('T', ' ')} (UTC)")
    if result.get("partial"):
        out.append("- **Aviso:** se alcanzó el tope de paquetes por análisis; las métricas son parciales.")

    report = result.get("report")
    if report:
        source = f"escrito por LLM ({esc(report['model'], 100)})" if report["source"] == "llm" else "basado en reglas"
        out += ["", f"## Informe {source}", "", esc(report["resumen"])]
        if report["hallazgos"]:
            out += ["", "### Hallazgos", ""]
            for h in report["hallazgos"]:
                out.append(f"- **[{esc(h['severidad'], 20)}] {esc(h['titulo'], 300)}**")
                out.append(f"  - Evidencia: {esc(h['evidencia'])}")
                out.append(f"  - Próximo paso: {esc(h['proximo_paso'])}")
        out += ["", f"**Limitaciones:** {esc(report['limitaciones'])}"]
        for note in (report.get("warning"), report.get("error")):
            if note:
                out += ["", f"> Nota: {esc(note)}"]

    names = {rule["id"]: rule["name"] for rule in result.get("dns_rules", []) + result.get("scan_rules", [])}
    rows = [
        [f["severity"], esc(names.get(f["rule"], f["rule"]), 200), esc(f["title"], 300), esc(_evidence_text(f))]
        for f in _rule_findings(result)
    ]
    out += ["", "## Hallazgos de las reglas", ""]
    out += _table(["Severidad", "Regla", "Hallazgo", "Evidencia"], rows, "Las reglas no marcaron hallazgos.")
    if result.get("scan_partial"):
        out += ["", "_Hubo más intentos de conexión de los que se siguen: las reglas de TCP vieron solo los primeros._"]

    out += ["", "## Protocolos", ""]
    out += _table(
        ["Protocolo", "Paquetes", "% paquetes", "Bytes"],
        [[esc(p["protocol"], 40), _thousands(p["packets"]), _pct(p["percent_packets"]), _fmt_bytes(p["bytes"])]
         for p in result["protocols"]],
        "Sin paquetes.",
    )
    out += ["", f"## Top {TOP_ROWS} IP por bytes", ""]
    out += _table(
        ["IP", "Enviados", "Recibidos", "Total"],
        [[code(t["ip"]), _fmt_bytes(t["bytes_sent"]), _fmt_bytes(t["bytes_received"]), _fmt_bytes(t["bytes_total"])]
         for t in result["top_ips"][:TOP_ROWS]],
        "Sin tráfico IP.",
    )
    out += ["", f"## Top {TOP_ROWS} conexiones", ""]
    out += _table(
        ["Protocolo", "Origen", "Destino", "Paquetes", "Bytes"],
        [[esc(c["protocol"], 40),
          code(f"{c['src']}:{c['sport']}" if c["sport"] is not None else c["src"]),
          code(f"{c['dst']}:{c['dport']}" if c["dport"] is not None else c["dst"]),
          _thousands(c["packets"]), _fmt_bytes(c["bytes"])]
         for c in result.get("top_connections", [])[:TOP_ROWS]],
        "Sin conexiones IP.",
    )

    dns = result["dns"]
    out += [
        "", "## DNS", "",
        f"{_thousands(dns['queries'])} consultas · {_thousands(dns.get('responses'))} respuestas · "
        f"{_thousands(dns['nxdomain'])} NXDOMAIN · {_thousands(dns['unique_names'])} nombres únicos", "",
    ]
    out += _table(
        ["Nombre", "Consultas"],
        [[code(q["name"]), _thousands(q["count"])] for q in dns.get("top_queries", [])[:TOP_ROWS]],
        "No se vieron consultas DNS.",
    )

    tls = result.get("tls", {})
    out += ["", "## Sitios contactados por TLS (SNI)", "", f"{_thousands(tls.get('client_hellos'))} saludos TLS", ""]
    out += _table(
        ["Servidor", "Conexiones", "Clientes"],
        [[code(t["name"]), _thousands(t["count"]), _thousands(t["clients"])] for t in tls.get("top_sni", [])[:TOP_ROWS]],
        "No se vieron saludos TLS con nombre de servidor.",
    )

    out += ["", "## Picos de tráfico", ""]
    out += _table(
        ["Segundo", "Paquetes", "Bytes", "× promedio"],
        [[str(p["second"]), _thousands(p["packets"]), _fmt_bytes(p["bytes"]), _fmt_num(p["ratio_to_avg"])]
         for p in result["traffic"]["peaks"]],
        "Ningún segundo supera el promedio.",
    )

    out += [
        "", "---", "",
        "_Generado por PCAP AI Analyzer. Las métricas salen de la captura; el informe es orientativo "
        "y sus hallazgos no confirman un incidente._",
    ]
    return "\n".join(out) + "\n"
