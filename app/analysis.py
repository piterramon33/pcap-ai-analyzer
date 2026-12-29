"""Orquesta el análisis de una captura: parser -> métricas -> reglas de DNS y de escaneo."""

from __future__ import annotations

import time
from pathlib import Path

from app.dns_rules import RULES, run_dns_rules
from app.metrics import accumulate
from app.parser import detect_format, iter_packets
from app.scan_rules import RULES as SCAN_RULES
from app.scan_rules import run_scan_rules

# Tope de paquetes por análisis: protege al servidor de capturas enormes de
# paquetes diminutos. Si se alcanza, el resultado se marca como parcial.
MAX_PACKETS = 3_000_000


def analyze_file(path: str | Path, display_name: str | None = None, max_packets: int = MAX_PACKETS) -> dict:
    path = Path(path)
    started = time.perf_counter()
    with path.open("rb") as fh:
        fmt = detect_format(fh.read(4))
    acc = accumulate(iter_packets(path, max_packets=max_packets))
    metrics = acc.result()
    return {
        "file": {
            "name": display_name or path.name,
            "size_bytes": path.stat().st_size,
            "format": fmt,
        },
        **metrics,
        "dns_findings": run_dns_rules(acc.dns_events),
        "dns_rules": RULES,
        "scan_findings": run_scan_rules(acc.syns),
        "scan_rules": SCAN_RULES,
        "scan_partial": acc.syns.truncated,
        "partial": metrics["capture"]["packets"] >= max_packets,
        "processing_seconds": round(time.perf_counter() - started, 3),
    }
