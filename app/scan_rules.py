"""Reglas simples y explicables sobre conexiones TCP.

* **Posible escaneo de puertos:** un origen intenta abrir conexiones (SYN sin
  ACK) a muchos puertos distintos de un mismo destino en poco tiempo. Cubre
  solo el escaneo "vertical" (un destino, muchos puertos).
* **Conexiones periódicas:** un origen abre conexiones nuevas a un mismo
  destino y puerto a intervalos casi regulares.

Ninguna distingue intención: el monitoreo, un escáner autorizado, los
chequeos de actualizaciones o un cliente de correo que consulta cada tantos
minutos producen los mismos patrones.
"""

from __future__ import annotations

import statistics

from app.dns_rules import SEVERITY_ORDER, Finding
from app.metrics import SynTracker

SCAN_WINDOW_SECONDS = 60.0
SCAN_MIN_PORTS = 25  # puertos distintos de un mismo destino dentro de la ventana
SCAN_HIGH_PORTS = 100  # desde acá la severidad sugerida es alta
MAX_PORT_EXAMPLES = 10

BEACON_MIN_CONNECTIONS = 8  # conexiones nuevas al mismo destino y puerto
BEACON_MIN_INTERVAL = 2.0  # segundos (mediana); por debajo es una ráfaga, no un patrón periódico
BEACON_TOLERANCE = 0.2  # un intervalo es "regular" si está a ±20 % de la mediana
BEACON_MIN_REGULAR = 0.8  # proporción de intervalos regulares para marcar el patrón
BEACON_MEDIUM_CONNECTIONS = 20  # desde acá la severidad sugerida es media
MAX_BEACON_FINDINGS = 10

RULES = [
    {
        "id": "port_scan",
        "name": "Posible escaneo de puertos",
        "explanation": (
            f"Un mismo origen manda SYN a {SCAN_MIN_PORTS} o más puertos TCP distintos de un mismo destino "
            f"dentro de {SCAN_WINDOW_SECONDS:g} segundos. Es el patrón de un escaneo de puertos, pero también "
            "lo producen herramientas de monitoreo o un escáner de vulnerabilidades autorizado. Si casi ningún "
            "puerto contesta con SYN-ACK, puede que estén cerrados o que la captura no haya registrado las respuestas."
        ),
    },
    {
        "id": "beaconing",
        "name": "Conexiones periódicas",
        "explanation": (
            f"Un mismo origen abre {BEACON_MIN_CONNECTIONS} o más conexiones nuevas a un mismo destino y puerto, "
            f"y al menos {BEACON_MIN_REGULAR:.0%} de los intervalos entre ellas están a ±{BEACON_TOLERANCE:.0%} "
            f"de la mediana (de {BEACON_MIN_INTERVAL:g} segundos o más). Un programa que se reporta solo a un "
            "servidor deja este patrón, pero también los chequeos de actualizaciones, los agentes de monitoreo "
            "o un cliente de correo que consulta cada tantos minutos."
        ),
    },
]


def _rule_explanation(rule_id: str) -> str:
    return next(r["explanation"] for r in RULES if r["id"] == rule_id)


def detect_port_scans(syns: SynTracker) -> list[Finding]:
    findings = []
    for (src, dst), ports in syns.first_seen.items():
        if len(ports) < SCAN_MIN_PORTS:
            continue
        times = sorted((ts, port) for port, ts in ports.items())
        best, best_lo, best_hi = 0, 0, 0
        lo = 0
        for hi in range(len(times)):
            while times[hi][0] - times[lo][0] > SCAN_WINDOW_SECONDS:
                lo += 1
            if hi - lo + 1 > best:
                best, best_lo, best_hi = hi - lo + 1, lo, hi
        if best < SCAN_MIN_PORTS:
            continue
        window = times[best_lo : best_hi + 1]
        window_ports = sorted(port for _, port in window)
        answered = [port for port in window_ports if (src, dst, port) in syns.answered]
        findings.append(
            Finding(
                rule="port_scan",
                title=f"Posible escaneo de puertos de {src} hacia {dst}",
                severity="alta" if best >= SCAN_HIGH_PORTS else "media",
                explanation=_rule_explanation("port_scan"),
                evidence={
                    "source": src,
                    "target": dst,
                    "distinct_ports_in_window": best,
                    "window_seconds": round(window[-1][0] - window[0][0], 3),
                    "window_start_ts": window[0][0],
                    "ports_answered": len(answered),
                    "answered_ports": answered[:MAX_PORT_EXAMPLES],
                    "example_ports": window_ports[:MAX_PORT_EXAMPLES],
                },
            )
        )
    findings.sort(key=lambda f: (-f.evidence["distinct_ports_in_window"], f.evidence["source"], f.evidence["target"]))
    return findings


def detect_beaconing(syns: SynTracker) -> list[Finding]:
    findings = []
    for (src, dst, port), starts in syns.starts.items():
        if len(starts) < BEACON_MIN_CONNECTIONS:
            continue
        times = sorted(starts)
        intervals = [b - a for a, b in zip(times, times[1:])]
        median = statistics.median(intervals)
        if median < BEACON_MIN_INTERVAL:
            continue
        regular = sum(1 for i in intervals if abs(i - median) <= BEACON_TOLERANCE * median)
        ratio = regular / len(intervals)
        if ratio < BEACON_MIN_REGULAR:
            continue
        findings.append(
            Finding(
                rule="beaconing",
                title=f"Conexiones periódicas de {src} hacia {dst}:{port}",
                severity="media" if len(times) >= BEACON_MEDIUM_CONNECTIONS else "baja",
                explanation=_rule_explanation("beaconing"),
                evidence={
                    "source": src,
                    "target": f"{dst}:{port}",
                    "connections": len(times),
                    "median_interval_seconds": round(median, 3),
                    "regular_intervals": f"{regular} de {len(intervals)}",
                    "min_interval_seconds": round(min(intervals), 3),
                    "max_interval_seconds": round(max(intervals), 3),
                    "span_seconds": round(times[-1] - times[0], 3),
                    "first_ts": times[0],
                },
            )
        )
    findings.sort(key=lambda f: (-f.evidence["connections"], f.evidence["source"], f.evidence["target"]))
    return findings[:MAX_BEACON_FINDINGS]


def run_scan_rules(syns: SynTracker) -> list[dict]:
    """Ejecuta las reglas de TCP y devuelve los hallazgos ordenados por severidad."""
    findings = detect_port_scans(syns) + detect_beaconing(syns)
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return [f.to_dict() for f in findings]
