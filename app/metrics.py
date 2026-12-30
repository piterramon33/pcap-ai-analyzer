"""Métricas de tráfico calculadas en una sola pasada.

Definiciones (también en el README):

* **Bytes**: longitud del paquete en el cable (`orig_len`/`wirelen`), no la
  longitud capturada; así un snaplen corto no achica el tráfico.
* **Duración**: último timestamp menos el primero (se usan mínimo y máximo,
  por si la captura viene desordenada).
* **Bytes por IP**: cada paquete suma a su IP de origen (enviados) y a la de
  destino (recibidos). El ranking usa el total.
* **Conexión**: protocolo + los dos extremos (IP, puerto), sin importar el
  sentido. Origen es quien mandó el primer paquete visto. ICMP y otros
  protocolos sin puertos se agrupan por par de IP.
* **Picos**: segundos con más bytes, comparados contra el promedio de bytes
  por segundo de toda la captura (incluye los segundos sin tráfico).
* **SNI**: nombre de servidor de cada ClientHello de TLS visto en TCP. El
  cliente es quien manda el ClientHello.
* **SYN**: para la regla de escaneo se guarda, por cada par (origen, destino),
  el primer instante en que el origen mandó un SYN sin ACK a cada puerto, y
  qué puertos contestaron con SYN-ACK. Para la regla de conexiones periódicas
  se guarda además el instante de cada conexión nueva por (origen, destino,
  puerto); un SYN repetido con el mismo puerto de origen es una
  retransmisión y no cuenta. Hay topes de entradas para que una inundación
  de SYN no agote la memoria.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from app.parser import TCP_ACK, TCP_SYN, PacketRecord

TOP_N = 10
TOP_PEAKS = 5
MAX_SERIES_POINTS = 600
MAX_SYN_ENTRIES = 200_000  # pares (origen, destino, puerto) que se siguen para la regla de escaneo
MAX_START_ENTRIES = 500_000  # inicios de conexión que se guardan para la regla de conexiones periódicas


class SynTracker:
    """SYN sin ACK por (origen, destino, puerto), cuáles recibieron SYN-ACK y cuándo empezó cada conexión."""

    def __init__(self, max_entries: int = MAX_SYN_ENTRIES, max_starts: int = MAX_START_ENTRIES) -> None:
        self.max_entries = max_entries
        self.max_starts = max_starts
        self.first_seen: dict[tuple[str, str], dict[int, float]] = {}
        self.answered: set[tuple[str, str, int]] = set()  # (origen del SYN, destino, puerto)
        self.starts: dict[tuple[str, str, int], list[float]] = {}  # (origen, destino, puerto) -> instantes
        self._last_sport: dict[tuple[str, str, int], int | None] = {}
        self.entries = 0
        self.start_entries = 0
        self.truncated = False

    def _add_start(self, rec: PacketRecord) -> None:
        key = (rec.src, rec.dst, rec.dport)
        if self._last_sport.get(key, -1) == rec.sport:
            return  # retransmisión del mismo SYN
        if self.start_entries >= self.max_starts:
            self.truncated = True
            return
        self._last_sport[key] = rec.sport
        self.starts.setdefault(key, []).append(rec.ts)
        self.start_entries += 1

    def add(self, rec: PacketRecord) -> None:
        flags = rec.tcp_flags
        if flags is None or not flags & TCP_SYN or rec.src is None or rec.dst is None:
            return
        if flags & TCP_ACK:  # SYN-ACK: responde a un SYN de dst hacia src en el puerto sport
            ports = self.first_seen.get((rec.dst, rec.src))
            if ports is not None and rec.sport in ports:
                self.answered.add((rec.dst, rec.src, rec.sport))
            return
        self._add_start(rec)
        ports = self.first_seen.get((rec.src, rec.dst))
        if ports is not None and rec.dport in ports:
            if rec.ts < ports[rec.dport]:
                ports[rec.dport] = rec.ts
            return
        if self.entries >= self.max_entries:
            self.truncated = True
            return
        if ports is None:
            ports = self.first_seen[(rec.src, rec.dst)] = {}
        ports[rec.dport] = rec.ts
        self.entries += 1


@dataclass(slots=True)
class DnsEvent:
    """Lo mínimo que necesitan las reglas de DNS."""

    ts: float
    client: str | None
    qname: str
    is_response: bool
    rcode: int


def _iso(ts: float) -> str | None:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None  # timestamp fuera del rango representable


class MetricsAccumulator:
    def __init__(self) -> None:
        self.packets = 0
        self.bytes = 0
        self.first_ts = math.inf
        self.last_ts = -math.inf
        self.proto_packets: Counter[str] = Counter()
        self.proto_bytes: Counter[str] = Counter()
        self.ip_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # enviados, recibidos, paquetes
        self.conversations: dict[tuple, list] = {}
        self.per_second: dict[int, list[int]] = defaultdict(lambda: [0, 0])  # paquetes, bytes
        self.dns_queries: Counter[str] = Counter()
        self.dns_responses = 0
        self.dns_nxdomain = 0
        self.dns_events: list[DnsEvent] = []
        self.tls_client_hellos = 0
        self.tls_sni: Counter[str] = Counter()
        self.tls_sni_clients: dict[str, set[str]] = defaultdict(set)
        self.syns = SynTracker()

    def add(self, rec: PacketRecord) -> None:
        self.packets += 1
        self.bytes += rec.length
        if rec.ts < self.first_ts:
            self.first_ts = rec.ts
        if rec.ts > self.last_ts:
            self.last_ts = rec.ts
        self.proto_packets[rec.proto] += 1
        self.proto_bytes[rec.proto] += rec.length

        bucket = self.per_second[int(rec.ts)]
        bucket[0] += 1
        bucket[1] += rec.length

        if rec.src is not None and rec.dst is not None:
            src_stats = self.ip_stats[rec.src]
            src_stats[0] += rec.length
            src_stats[2] += 1
            dst_stats = self.ip_stats[rec.dst]
            dst_stats[1] += rec.length
            dst_stats[2] += 1

            a = (rec.src, -1 if rec.sport is None else rec.sport)
            b = (rec.dst, -1 if rec.dport is None else rec.dport)
            key = (rec.proto, a, b) if a <= b else (rec.proto, b, a)
            conv = self.conversations.get(key)
            if conv is None:
                # [protocolo, origen, puerto origen, destino, puerto destino, paquetes, bytes]
                conv = [rec.proto, rec.src, rec.sport, rec.dst, rec.dport, 0, 0]
                self.conversations[key] = conv
            conv[5] += 1
            conv[6] += rec.length

        if rec.tcp_flags is not None:
            self.syns.add(rec)
            if rec.tls_client_hello:
                self.tls_client_hellos += 1
                if rec.sni:
                    self.tls_sni[rec.sni] += 1
                    if rec.src:
                        self.tls_sni_clients[rec.sni].add(rec.src)

        if rec.dns is not None:
            d = rec.dns
            if d.is_response:
                self.dns_responses += 1
                if d.rcode == 3:
                    self.dns_nxdomain += 1
                client = rec.dst
            else:
                self.dns_queries[d.qname] += 1
                client = rec.src
            self.dns_events.append(DnsEvent(rec.ts, client, d.qname, d.is_response, d.rcode))

    # --- resultados ---------------------------------------------------------

    def _traffic(self) -> dict:
        if not self.packets:
            return {"bucket_seconds": 1, "series": [], "avg_bytes_per_second": 0, "peaks": []}
        start, end = int(self.first_ts), int(self.last_ts)
        span = end - start + 1
        avg = self.bytes / span
        bucket = max(1, math.ceil(span / MAX_SERIES_POINTS))
        # Se recorren solo los segundos con tráfico: un timestamp absurdo (0 o
        # muy lejano) agranda el bloque, pero no la cantidad de iteraciones.
        n_buckets = math.ceil(span / bucket)
        packets_by_bucket = [0] * n_buckets
        bytes_by_bucket = [0] * n_buckets
        for sec, (p, b) in self.per_second.items():
            idx = (sec - start) // bucket
            packets_by_bucket[idx] += p
            bytes_by_bucket[idx] += b
        series = [
            {"t": i * bucket, "packets": packets_by_bucket[i], "bytes": bytes_by_bucket[i]} for i in range(n_buckets)
        ]

        # Solo cuentan como picos los segundos por encima del promedio.
        above = [kv for kv in self.per_second.items() if kv[1][1] > avg]
        top = sorted(above, key=lambda kv: (-kv[1][1], kv[0]))[:TOP_PEAKS]
        peaks = [
            {
                "second": sec - start,
                "timestamp": _iso(sec),
                "packets": p,
                "bytes": b,
                "ratio_to_avg": round(b / avg, 2) if avg else 0,
            }
            for sec, (p, b) in top
        ]
        return {
            "bucket_seconds": bucket,
            "series": series,
            "avg_bytes_per_second": round(avg, 1),
            "peaks": peaks,
        }

    def result(self) -> dict:
        has_packets = self.packets > 0
        duration = (self.last_ts - self.first_ts) if has_packets else 0.0

        protocols = [
            {
                "protocol": proto,
                "packets": count,
                "bytes": self.proto_bytes[proto],
                "percent_packets": round(100 * count / self.packets, 2),
            }
            for proto, count in sorted(self.proto_packets.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

        top_ips = sorted(self.ip_stats.items(), key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0]))[:TOP_N]
        top_ips_out = [
            {
                "ip": ip,
                "bytes_sent": s[0],
                "bytes_received": s[1],
                "bytes_total": s[0] + s[1],
                "packets": s[2],
            }
            for ip, s in top_ips
        ]

        top_conv = sorted(self.conversations.values(), key=lambda c: (-c[6], -c[5], c[1]))[:TOP_N]
        top_conv_out = [
            {
                "protocol": c[0],
                "src": c[1],
                "sport": c[2],
                "dst": c[3],
                "dport": c[4],
                "packets": c[5],
                "bytes": c[6],
            }
            for c in top_conv
        ]

        return {
            "capture": {
                "packets": self.packets,
                "bytes": self.bytes,
                "start": _iso(self.first_ts) if has_packets else None,
                "end": _iso(self.last_ts) if has_packets else None,
                "duration_seconds": round(duration, 3),
            },
            "protocols": protocols,
            "top_ips": top_ips_out,
            "top_connections": top_conv_out,
            "dns": {
                "queries": sum(self.dns_queries.values()),
                "responses": self.dns_responses,
                "nxdomain": self.dns_nxdomain,
                "unique_names": len(self.dns_queries),
                "top_queries": [
                    {"name": name, "count": n}
                    for name, n in sorted(self.dns_queries.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_N]
                ],
            },
            "tls": {
                "client_hellos": self.tls_client_hellos,
                "with_sni": sum(self.tls_sni.values()),
                "unique_names": len(self.tls_sni),
                "top_sni": [
                    {"name": name, "count": n, "clients": len(self.tls_sni_clients[name])}
                    for name, n in sorted(self.tls_sni.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_N]
                ],
            },
            "traffic": self._traffic(),
        }


def accumulate(records: Iterable[PacketRecord]) -> MetricsAccumulator:
    acc = MetricsAccumulator()
    for rec in records:
        acc.add(rec)
    return acc


def compute_metrics(records: Iterable[PacketRecord]) -> tuple[dict, list[DnsEvent]]:
    acc = accumulate(records)
    return acc.result(), acc.dns_events
