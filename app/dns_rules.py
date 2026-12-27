"""Reglas simples y explicables para detectar DNS poco habitual.

No son detección de malware: marcan patrones que *pueden* corresponder a
túneles DNS, algoritmos de generación de dominios (DGA) o configuraciones
rotas, y que requieren verificación manual. Cada regla devuelve evidencia
concreta (nombres, conteos, ventanas de tiempo) para poder revisarla.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from functools import lru_cache

from app.metrics import DnsEvent

# --- Umbrales ---------------------------------------------------------------

# Regla 1: dominios muy largos.
LONG_DOMAIN_MIN_LENGTH = 60  # caracteres del nombre completo (el máximo DNS es 253)
LONG_LABEL_MIN_LENGTH = 40  # caracteres de una sola etiqueta (el máximo DNS es 63)
LONG_DOMAIN_MEDIUM_COUNT = 3  # nombres largos distintos bajo el mismo dominio base -> severidad media
MAX_EXAMPLES = 5

# Regla 2: tasa de NXDOMAIN por cliente.
NXDOMAIN_MIN_RESPONSES = 10  # con menos respuestas la tasa no es representativa
NXDOMAIN_RATE_THRESHOLD = 0.30
NXDOMAIN_MEDIUM_RATE = 0.60

# Regla 3: ráfaga de consultas a un mismo dominio base.
BURST_WINDOW_SECONDS = 10.0
BURST_MIN_QUERIES = 20
BURST_HIGH_UNIQUE_RATIO = 0.9  # casi cada consulta es un subdominio nuevo -> severidad alta

RCODE_NXDOMAIN = 3


@lru_cache(maxsize=1)
def _suffix_list():
    """Public Suffix List incluida en el paquete `publicsuffixlist`: no usa la red.

    Incluye la sección privada (github.io, blogspot.com...), para que cada usuario de
    esos servicios cuente como un dominio aparte. Cargarla tarda un par de segundos,
    así que se hace una sola vez y recién cuando hace falta.
    """
    from publicsuffixlist import PublicSuffixList

    return PublicSuffixList()

RULES = [
    {
        "id": "long_domain",
        "name": "Dominios muy largos",
        "explanation": (
            f"Nombres de {LONG_DOMAIN_MIN_LENGTH} o más caracteres, o con alguna etiqueta de "
            f"{LONG_LABEL_MIN_LENGTH} o más. Los nombres legítimos rara vez son tan largos; "
            "los túneles DNS suelen codificar datos dentro del subdominio."
        ),
    },
    {
        "id": "nxdomain_rate",
        "name": "Alta tasa de NXDOMAIN",
        "explanation": (
            f"Clientes con al menos {NXDOMAIN_MIN_RESPONSES} respuestas DNS y {NXDOMAIN_RATE_THRESHOLD:.0%} "
            "o más de ellas con NXDOMAIN (el dominio no existe). Puede deberse a un error de "
            "configuración o a software que prueba muchos dominios generados (DGA)."
        ),
    },
    {
        "id": "query_burst",
        "name": "Muchas consultas a un mismo dominio en poco tiempo",
        "explanation": (
            f"{BURST_MIN_QUERIES} o más consultas al mismo dominio base dentro de "
            f"{BURST_WINDOW_SECONDS:g} segundos. Si además casi todas apuntan a subdominios "
            "distintos, el patrón es compatible con un túnel DNS; también puede ser un servicio "
            "legítimo muy activo (CDN, telemetría)."
        ),
    },
]


@dataclass
class Finding:
    rule: str
    title: str
    severity: str  # "baja" | "media" | "alta"
    explanation: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def warm_up() -> None:
    """Carga la Public Suffix List por adelantado (la primera carga tarda unos segundos)."""
    try:
        _suffix_list()
    except Exception:  # si falla, base_domain cae al nombre completo igual que antes
        pass


@lru_cache(maxsize=65_536)
def base_domain(name: str) -> str:
    """Dominio registrable según la Public Suffix List.

    www.example.com -> example.com, a.b.co.uk -> b.co.uk, x.user1.github.io -> user1.github.io.
    Un nombre que es en sí un sufijo público (localhost, co.uk) se devuelve tal cual.
    """
    normalized = ".".join(label for label in name.rstrip(".").lower().split(".") if label)
    if not normalized:
        return normalized
    try:
        return _suffix_list().privatesuffix(normalized) or normalized
    except Exception:  # noqa: BLE001 - un nombre raro no debe cortar el análisis
        return normalized


def is_long_domain(name: str) -> bool:
    if len(name) >= LONG_DOMAIN_MIN_LENGTH:
        return True
    return any(len(label) >= LONG_LABEL_MIN_LENGTH for label in name.split("."))


def _rule_explanation(rule_id: str) -> str:
    return next(r["explanation"] for r in RULES if r["id"] == rule_id)


def detect_long_domains(events: Iterable[DnsEvent]) -> list[Finding]:
    by_base: dict[str, dict] = defaultdict(lambda: {"names": set(), "clients": set(), "queries": 0})
    for ev in events:
        if ev.is_response or not is_long_domain(ev.qname):
            continue
        group = by_base[base_domain(ev.qname)]
        group["names"].add(ev.qname)
        group["queries"] += 1
        if ev.client:
            group["clients"].add(ev.client)

    findings = []
    for base, g in sorted(by_base.items(), key=lambda kv: (-len(kv[1]["names"]), kv[0])):
        names = sorted(g["names"], key=lambda n: (-len(n), n))
        severity = "media" if len(names) >= LONG_DOMAIN_MEDIUM_COUNT else "baja"
        findings.append(
            Finding(
                rule="long_domain",
                title=f"Posibles nombres DNS anómalos bajo {base}",
                severity=severity,
                explanation=_rule_explanation("long_domain"),
                evidence={
                    "base_domain": base,
                    "distinct_long_names": len(names),
                    "queries": g["queries"],
                    "max_length": len(names[0]),
                    "examples": names[:MAX_EXAMPLES],
                    "clients": sorted(g["clients"]),
                },
            )
        )
    return findings


def detect_nxdomain_rate(events: Iterable[DnsEvent]) -> list[Finding]:
    stats: dict[str, list] = defaultdict(lambda: [0, 0, set()])  # respuestas, nxdomain, nombres NX
    for ev in events:
        if not ev.is_response or ev.client is None:
            continue
        s = stats[ev.client]
        s[0] += 1
        if ev.rcode == RCODE_NXDOMAIN:
            s[1] += 1
            s[2].add(ev.qname)

    findings = []
    for client, (responses, nx, nx_names) in sorted(stats.items(), key=lambda kv: (-kv[1][1], kv[0])):
        if responses < NXDOMAIN_MIN_RESPONSES:
            continue
        rate = nx / responses
        if rate < NXDOMAIN_RATE_THRESHOLD:
            continue
        findings.append(
            Finding(
                rule="nxdomain_rate",
                title=f"Alta tasa de NXDOMAIN para el cliente {client}",
                severity="media" if rate >= NXDOMAIN_MEDIUM_RATE else "baja",
                explanation=_rule_explanation("nxdomain_rate"),
                evidence={
                    "client": client,
                    "responses": responses,
                    "nxdomain": nx,
                    "nxdomain_rate": round(rate, 3),
                    "distinct_nxdomain_names": len(nx_names),
                    "examples": sorted(nx_names)[:MAX_EXAMPLES],
                },
            )
        )
    return findings


def detect_query_bursts(events: Iterable[DnsEvent]) -> list[Finding]:
    by_base: dict[str, list[DnsEvent]] = defaultdict(list)
    for ev in events:
        if not ev.is_response:
            by_base[base_domain(ev.qname)].append(ev)

    findings = []
    for base, evs in by_base.items():
        if len(evs) < BURST_MIN_QUERIES:
            continue
        evs.sort(key=lambda e: e.ts)
        best_count, best_lo, best_hi = 0, 0, 0
        lo = 0
        for hi in range(len(evs)):
            while evs[hi].ts - evs[lo].ts > BURST_WINDOW_SECONDS:
                lo += 1
            if hi - lo + 1 > best_count:
                best_count, best_lo, best_hi = hi - lo + 1, lo, hi
        if best_count < BURST_MIN_QUERIES:
            continue
        window = evs[best_lo : best_hi + 1]
        unique = {e.qname for e in window}
        unique_ratio = len(unique) / len(window)
        findings.append(
            Finding(
                rule="query_burst",
                title=f"Ráfaga de consultas DNS a {base}",
                severity="alta" if unique_ratio >= BURST_HIGH_UNIQUE_RATIO else "media",
                explanation=_rule_explanation("query_burst"),
                evidence={
                    "base_domain": base,
                    "queries_in_window": len(window),
                    "window_seconds": round(window[-1].ts - window[0].ts, 3),
                    "window_start_ts": window[0].ts,
                    "distinct_names_in_window": len(unique),
                    "unique_ratio": round(unique_ratio, 3),
                    "clients": sorted({e.client for e in window if e.client}),
                    "examples": sorted(unique)[:MAX_EXAMPLES],
                },
            )
        )
    findings.sort(key=lambda f: (-f.evidence["queries_in_window"], f.evidence["base_domain"]))
    return findings


SEVERITY_ORDER = {"alta": 0, "media": 1, "baja": 2}


def run_dns_rules(events: list[DnsEvent]) -> list[dict]:
    """Ejecuta las tres reglas y devuelve los hallazgos ordenados por severidad."""
    findings = detect_long_domains(events) + detect_nxdomain_rate(events) + detect_query_bursts(events)
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return [f.to_dict() for f in findings]
