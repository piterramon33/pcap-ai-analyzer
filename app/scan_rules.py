"""Regla simple y explicable para un posible escaneo de puertos TCP.

Marca a un origen que intenta abrir conexiones (SYN sin ACK) a muchos puertos
distintos de un mismo destino en poco tiempo. No distingue intención: también
lo hacen herramientas de monitoreo o un escáner de vulnerabilidades autorizado.
Cubre solo el escaneo "vertical" (un destino, muchos puertos) sobre TCP.
"""

from __future__ import annotations

from app.dns_rules import SEVERITY_ORDER, Finding
from app.metrics import SynTracker

SCAN_WINDOW_SECONDS = 60.0
SCAN_MIN_PORTS = 25  # puertos distintos de un mismo destino dentro de la ventana
SCAN_HIGH_PORTS = 100  # desde acá la severidad sugerida es alta
MAX_PORT_EXAMPLES = 10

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
]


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
                explanation=RULES[0]["explanation"],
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


def run_scan_rules(syns: SynTracker) -> list[dict]:
    """Ejecuta la regla de escaneo y devuelve los hallazgos ordenados por severidad."""
    findings = detect_port_scans(syns)
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return [f.to_dict() for f in findings]
