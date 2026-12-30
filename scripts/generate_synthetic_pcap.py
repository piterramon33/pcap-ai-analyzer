"""Genera una captura .pcap/.pcapng sintética y determinística con Scapy.

No contiene tráfico real de nadie: usa direcciones privadas (10.0.0.0/8),
rangos de documentación (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32) y dominios reservados (.example, .test, example.com).

El escenario base dura 60 segundos e incluye, a propósito, un caso positivo y
uno negativo para cada regla de DNS, ClientHello de TLS con y sin SNI, un
escaneo de puertos, conexiones periódicas y un pico de tráfico en el segundo 30. Los tests usan las
constantes de este módulo como verdad de referencia.

Uso (PowerShell):
    python scripts/generate_synthetic_pcap.py --out samples/synthetic.pcap
    python scripts/generate_synthetic_pcap.py --out samples/synthetic.pcapng --format pcapng
    python scripts/generate_synthetic_pcap.py --out samples/big.pcap --target-mb 50
"""

from __future__ import annotations

import argparse
import logging
import random
import struct
from pathlib import Path

logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.layers.dns import DNS, DNSQR, DNSRR  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402
from scapy.packet import Packet, Raw  # noqa: E402
from scapy.utils import PcapNgWriter, PcapWriter  # noqa: E402

# --- Verdad de referencia del escenario ------------------------------------

SEED = 1337
BASE_TS = 1768478400  # 2026-01-15 12:00:00 UTC
SCENARIO_DURATION = 60.0

CLIENT_A = "10.0.0.10"  # usuario normal (casos negativos)
CLIENT_B = "10.0.0.11"  # HTTP + ICMP
BULK_HOST = "10.0.0.12"  # genera el pico de tráfico
RESOLVER = "10.0.0.53"
TUNNEL_HOST = "10.0.0.66"  # dominios largos + ráfaga a un mismo dominio
DGA_HOST = "10.0.0.77"  # muchas respuestas NXDOMAIN

WEB_SERVER = "192.0.2.10"
HTTP_SERVER = "198.51.100.20"
BULK_DST = "203.0.113.50"
V6_A = "2001:db8::10"
V6_B = "2001:db8::20"

PEAK_SECOND = 30
PEAK_PACKETS = 300
PEAK_PAYLOAD = 1000

LONG_DOMAIN_BASE = "tunnel.example"
LONG_DOMAIN_COUNT = 3
# 45 caracteres y etiqueta más larga de 33: no debe dispararse la regla.
NOT_LONG_DOMAIN = "a-reasonably-long-but-normal-name.example.com"

BURST_DOMAIN = "burst.example"
BURST_QUERIES = 30
BURST_START = 20.0
BURST_SPAN = 5.0

NORMAL_REPEATED_DOMAIN = "www.example.com"  # 5 consultas espaciadas: no es ráfaga

DGA_QUERIES = 15
DGA_NXDOMAIN = 12

CLIENT_A_RESPONSES = 10
CLIENT_A_NXDOMAIN = 1

# TLS: CLIENT_A abre una sesión con SNI, CLIENT_B dos con otro SNI y una
# tercera directo a la IP, sin SNI.
SNI_CLIENT_A = "www.example.com"
SNI_CLIENT_B = "api.example.net"
SNI_CLIENT_B_SESSIONS = 2
TLS_CLIENT_HELLOS = 1 + SNI_CLIENT_B_SESSIONS + 1

# Escaneo de puertos: SCANNER manda un SYN a cada puerto de SCAN_PORTS; solo
# SCAN_OPEN_PORTS contestan con SYN-ACK y el resto con RST.
SCANNER = "10.0.0.99"
SCAN_TARGET = "10.0.0.20"
SCAN_PORTS = (
    [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
    + [8443, 8888, 9000, 9090, 9200, 5432, 6379, 27017, 11211, 2049, 389, 636, 1433, 1521, 161, 5060]
    + [554, 631, 873, 179]
)
SCAN_OPEN_PORTS = (22, 80)
SCAN_START = 50.0
SCAN_STEP = 0.1

# Conexiones periódicas: BEACON_HOST abre una conexión nueva a BEACON_DST cada
# BEACON_PERIOD segundos, con hasta ±BEACON_JITTER de variación.
BEACON_HOST = "10.0.0.44"
BEACON_DST = "198.51.100.77"
BEACON_PORT = 443
BEACON_START = 3.0
BEACON_PERIOD = 5.0
BEACON_JITTER = 0.15
BEACON_COUNT = 12
BEACON_PAYLOAD = 180

_MAC = {
    CLIENT_A: "02:00:00:00:00:10",
    CLIENT_B: "02:00:00:00:00:11",
    BULK_HOST: "02:00:00:00:00:12",
    SCAN_TARGET: "02:00:00:00:00:20",
    RESOLVER: "02:00:00:00:00:53",
    TUNNEL_HOST: "02:00:00:00:00:66",
    DGA_HOST: "02:00:00:00:00:77",
    SCANNER: "02:00:00:00:00:99",
    BEACON_HOST: "02:00:00:00:00:44",
}
_GATEWAY_MAC = "02:00:00:00:00:01"


def _mac(ip: str) -> str:
    return _MAC.get(ip, _GATEWAY_MAC)


def _ether(src_ip: str, dst_ip: str) -> Ether:
    return Ether(src=_mac(src_ip), dst=_mac(dst_ip))


def _dns_pair(
    t: float,
    client: str,
    qname: str,
    qid: int,
    nxdomain: bool = False,
    sport: int = 53000,
) -> list[tuple[float, Packet]]:
    """Una consulta A y su respuesta (NOERROR con un registro, o NXDOMAIN)."""
    query = (
        _ether(client, RESOLVER)
        / IP(src=client, dst=RESOLVER)
        / UDP(sport=sport, dport=53)
        / DNS(id=qid, rd=1, qd=DNSQR(qname=qname, qtype="A"))
    )
    if nxdomain:
        dns_resp = DNS(id=qid, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname=qname, qtype="A"))
    else:
        dns_resp = DNS(
            id=qid,
            qr=1,
            rd=1,
            ra=1,
            rcode=0,
            qd=DNSQR(qname=qname, qtype="A"),
            an=DNSRR(rrname=qname, type="A", ttl=300, rdata="192.0.2.80"),
        )
    resp = _ether(RESOLVER, client) / IP(src=RESOLVER, dst=client) / UDP(sport=53, dport=sport) / dns_resp
    return [(t, query), (t + 0.02, resp)]


def _tls_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def client_hello(server_name: str | None, seed: str = "") -> bytes:
    """Registro TLS con un ClientHello de TLS 1.3 (RFC 8446, sección 4.1.2), con o sin SNI.

    Los bytes aleatorios salen de un generador propio con semilla de texto, así que el
    resultado es siempre el mismo y no altera el resto del escenario.
    """
    rng = random.Random(f"tls|{server_name}|{seed}")
    random_bytes = bytes(rng.randrange(256) for _ in range(32))
    session_id = bytes(rng.randrange(256) for _ in range(32))
    key = bytes(rng.randrange(256) for _ in range(32))

    exts = _tls_ext(0x000A, struct.pack("!HH", 2, 0x001D))  # supported_groups: x25519
    if server_name is not None:
        name = server_name.encode("ascii")
        entry = b"\x00" + struct.pack("!H", len(name)) + name  # host_name
        exts += _tls_ext(0x0000, struct.pack("!H", len(entry)) + entry)
    exts += _tls_ext(0x002B, b"\x02\x03\x04")  # supported_versions: TLS 1.3
    exts += _tls_ext(0x000D, struct.pack("!HHH", 4, 0x0403, 0x0804))  # signature_algorithms
    exts += _tls_ext(0x0033, struct.pack("!HHH", 36, 0x001D, 32) + key)  # key_share
    suites = struct.pack("!HHHH", 0x1301, 0x1302, 0x1303, 0xC02F)
    body = (
        b"\x03\x03"
        + random_bytes
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", len(suites))
        + suites
        + b"\x01\x00"  # un método de compresión: null
        + struct.pack("!H", len(exts))
        + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _tls_session(t: float, client: str, sport: int, server_name: str | None) -> list[tuple[float, Packet]]:
    """Handshake TCP y ClientHello hacia WEB_SERVER:443."""
    s = WEB_SERVER
    seq = 2000 + sport
    hello = client_hello(server_name, seed=f"{client}:{sport}")
    return [
        (t, _ether(client, s) / IP(src=client, dst=s) / TCP(sport=sport, dport=443, flags="S", seq=seq)),
        (t + 0.01, _ether(s, client) / IP(src=s, dst=client) / TCP(sport=443, dport=sport, flags="SA", seq=9000, ack=seq + 1)),
        (t + 0.02, _ether(client, s) / IP(src=client, dst=s) / TCP(sport=sport, dport=443, flags="A", seq=seq + 1, ack=9001)),
        (
            t + 0.03,
            _ether(client, s)
            / IP(src=client, dst=s)
            / TCP(sport=sport, dport=443, flags="PA", seq=seq + 1, ack=9001)
            / Raw(hello),
        ),
    ]


def long_domain_names(rng: random.Random) -> list[str]:
    names = []
    for _ in range(LONG_DOMAIN_COUNT):
        label = "".join(rng.choice("0123456789abcdef") for _ in range(50))
        names.append(f"{label}.data.{LONG_DOMAIN_BASE}")
    return names


def build_scenario(seed: int = SEED) -> list[tuple[float, Packet]]:
    """Devuelve una lista ordenada de (segundos desde el inicio, paquete)."""
    rng = random.Random(seed)
    pkts: list[tuple[float, Packet]] = []
    qid = 1

    # ARP al inicio (t=0) para fijar el comienzo de la captura.
    pkts.append((0.0, Ether(src=_mac(CLIENT_A), dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=CLIENT_A, pdst=RESOLVER)))
    pkts.append((0.001, Ether(src=_mac(RESOLVER), dst=_mac(CLIENT_A)) / ARP(op=2, psrc=RESOLVER, pdst=CLIENT_A)))

    # Sesión HTTPS de CLIENT_A con WEB_SERVER: handshake + 40 segmentos de datos.
    c, s = CLIENT_A, WEB_SERVER
    pkts.append((1.0, _ether(c, s) / IP(src=c, dst=s) / TCP(sport=50000, dport=443, flags="S", seq=1000)))
    pkts.append((1.01, _ether(s, c) / IP(src=s, dst=c) / TCP(sport=443, dport=50000, flags="SA", seq=5000, ack=1001)))
    pkts.append((1.02, _ether(c, s) / IP(src=c, dst=s) / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001)))
    pkts.append(
        (
            1.03,
            _ether(c, s)
            / IP(src=c, dst=s)
            / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001)
            / Raw(client_hello(SNI_CLIENT_A, seed="client-a")),
        )
    )
    for i in range(40):
        t = 2.0 + i * 1.2
        pkts.append(
            (t, _ether(s, c) / IP(src=s, dst=c) / TCP(sport=443, dport=50000, flags="PA") / Raw(b"\x17" * 1400))
        )

    # HTTP en claro de CLIENT_B.
    c, s = CLIENT_B, HTTP_SERVER
    for i in range(10):
        t = 5.0 + i * 0.5
        pkts.append((t, _ether(c, s) / IP(src=c, dst=s) / TCP(sport=50100, dport=80, flags="PA") / Raw(b"G" * 500)))

    # Sesiones TLS de CLIENT_B: dos con SNI y una directo a la IP, sin SNI.
    for i in range(SNI_CLIENT_B_SESSIONS):
        pkts += _tls_session(8.0 + i * 0.5, CLIENT_B, 50200 + i, SNI_CLIENT_B)
    pkts += _tls_session(9.0, CLIENT_B, 50200 + SNI_CLIENT_B_SESSIONS, None)

    # Escaneo de puertos: un SYN por puerto; los abiertos contestan SYN-ACK y el resto RST.
    for i, port in enumerate(SCAN_PORTS):
        t = SCAN_START + i * SCAN_STEP
        pkts.append(
            (t, _ether(SCANNER, SCAN_TARGET) / IP(src=SCANNER, dst=SCAN_TARGET) / TCP(sport=61000, dport=port, flags="S"))
        )
        reply = "SA" if port in SCAN_OPEN_PORTS else "RA"
        pkts.append(
            (
                t + 0.002,
                _ether(SCAN_TARGET, SCANNER)
                / IP(src=SCAN_TARGET, dst=SCANNER)
                / TCP(sport=port, dport=61000, flags=reply, ack=1),
            )
        )

    # Conexiones periódicas: handshake y un registro TLS de datos, cada 5 s con variación.
    beacon_rng = random.Random("beacon")  # generador propio: no altera el resto del escenario
    for i in range(BEACON_COUNT):
        t = BEACON_START + i * BEACON_PERIOD + beacon_rng.uniform(-BEACON_JITTER, BEACON_JITTER)
        c, s, sport = BEACON_HOST, BEACON_DST, 51000 + i
        pkts += [
            (t, _ether(c, s) / IP(src=c, dst=s) / TCP(sport=sport, dport=BEACON_PORT, flags="S", seq=100)),
            (t + 0.02, _ether(s, c) / IP(src=s, dst=c) / TCP(sport=BEACON_PORT, dport=sport, flags="SA", seq=700, ack=101)),
            (t + 0.04, _ether(c, s) / IP(src=c, dst=s) / TCP(sport=sport, dport=BEACON_PORT, flags="A", seq=101, ack=701)),
            (
                t + 0.05,
                _ether(c, s)
                / IP(src=c, dst=s)
                / TCP(sport=sport, dport=BEACON_PORT, flags="PA", seq=101, ack=701)
                / Raw(b"\x17\x03\x03" + (BEACON_PAYLOAD - 5).to_bytes(2, "big") + b"\x00" * (BEACON_PAYLOAD - 5)),
            ),
        ]

    # ICMP echo (4 pares).
    for i in range(4):
        t = 10.0 + i
        pkts.append((t, _ether(CLIENT_B, WEB_SERVER) / IP(src=CLIENT_B, dst=WEB_SERVER) / ICMP(type=8, id=1, seq=i)))
        pkts.append(
            (t + 0.005, _ether(WEB_SERVER, CLIENT_B) / IP(src=WEB_SERVER, dst=CLIENT_B) / ICMP(type=0, id=1, seq=i))
        )

    # IPv6: 2 ICMPv6 echo y 2 UDP.
    v6eth = Ether(src="02:00:00:00:01:10", dst="02:00:00:00:01:20")
    pkts.append((12.0, v6eth / IPv6(src=V6_A, dst=V6_B) / ICMPv6EchoRequest(id=7, seq=1)))
    pkts.append((12.01, v6eth / IPv6(src=V6_B, dst=V6_A) / ICMPv6EchoReply(id=7, seq=1)))
    pkts.append((14.0, v6eth / IPv6(src=V6_A, dst=V6_B) / UDP(sport=40000, dport=5000) / Raw(b"v6" * 50)))
    pkts.append((14.01, v6eth / IPv6(src=V6_B, dst=V6_A) / UDP(sport=5000, dport=40000) / Raw(b"v6" * 50)))

    # DNS normal de CLIENT_A: 10 respuestas, 1 NXDOMAIN (10 %): no debe dispararse.
    normal = (
        [(0.5 + i * 14.6, NORMAL_REPEATED_DOMAIN, False) for i in range(5)]  # 0.5 ... 58.9
        + [(3.0, "mail.example.org", False), (33.0, "mail.example.org", False)]
        + [(7.0, "api.example.net", False), (37.0, "api.example.net", False)]
        + [(40.0, "wwww.example.com", True)]
    )
    for t, name, nx in normal:
        pkts += _dns_pair(t, CLIENT_A, name, qid, nxdomain=nx)
        qid += 1
    # Nombre largo pero dentro de los umbrales (caso negativo de la regla 1).
    pkts += _dns_pair(41.0, CLIENT_B, NOT_LONG_DOMAIN, qid)
    qid += 1

    # Dominios muy largos (caso positivo de la regla 1).
    for i, name in enumerate(long_domain_names(rng)):
        pkts += _dns_pair(16.0 + i, TUNNEL_HOST, name, qid, sport=53100)
        qid += 1

    # Ráfaga: 30 subdominios únicos de burst.example en 5 segundos (regla 3).
    step = BURST_SPAN / BURST_QUERIES
    for i in range(BURST_QUERIES):
        sub = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(10))
        pkts += _dns_pair(BURST_START + i * step, TUNNEL_HOST, f"{sub}.{BURST_DOMAIN}", qid, sport=53200)
        qid += 1

    # Muchas NXDOMAIN de DGA_HOST: 12 de 15 (80 %) (regla 2).
    for i in range(DGA_QUERIES):
        label = "".join(rng.choice("bcdfghjklmnpqrstvwxz") for _ in range(12))
        pkts += _dns_pair(45.0 + i * 0.6, DGA_HOST, f"{label}.test", qid, nxdomain=i < DGA_NXDOMAIN, sport=53300)
        qid += 1

    # Pico de tráfico: 300 datagramas UDP de 1000 bytes en el segundo 30.
    for i in range(PEAK_PACKETS):
        t = PEAK_SECOND + i * (0.99 / PEAK_PACKETS)
        pkts.append(
            (
                t,
                _ether(BULK_HOST, BULK_DST)
                / IP(src=BULK_HOST, dst=BULK_DST)
                / UDP(sport=40000, dport=9999)
                / Raw(b"\x00" * PEAK_PAYLOAD),
            )
        )

    # Último paquete en t=60 para fijar la duración.
    pkts.append(
        (
            SCENARIO_DURATION,
            _ether(CLIENT_A, WEB_SERVER) / IP(src=CLIENT_A, dst=WEB_SERVER) / TCP(sport=50000, dport=443, flags="FA"),
        )
    )

    pkts.sort(key=lambda item: item[0])
    return pkts


def _dns_pool(rng: random.Random) -> list[bytes]:
    """Relleno de consultas y respuestas DNS: simula la captura de un resolver."""
    pool = []
    for i in range(64):
        client = f"10.0.2.{1 + i % 50}"
        name = f"host{rng.randrange(10_000)}.zone{i % 16}.example"
        for pkt in _dns_pair(0.0, client, name, 1000 + i, nxdomain=(i % 10 == 0), sport=30000 + i):
            pool.append(bytes(pkt[1]))
    return pool


def _background_pool(rng: random.Random, filler: str = "mixed") -> list[bytes]:
    """Paquetes de relleno para inflar el archivo en el benchmark."""
    if filler == "dns":
        return _dns_pool(rng)
    pool = []
    for i in range(64):
        client = f"10.0.1.{1 + i % 50}"
        server = f"192.0.2.{100 + i % 20}"
        size = rng.choice([60, 200, 576, 1200, 1400])
        if i % 4 == 0:
            pkt = Ether() / IP(src=client, dst=server) / UDP(sport=41000 + i, dport=4500) / Raw(b"u" * size)
        else:
            pkt = (
                Ether()
                / IP(src=server, dst=client)
                / TCP(sport=443, dport=42000 + i, flags="PA")
                / Raw(b"t" * size)
            )
        pool.append(bytes(pkt))
    return pool


def write_capture(
    path: str | Path, fmt: str = "pcap", target_mb: float = 0.0, seed: int = SEED, filler: str = "mixed"
) -> int:
    """Escribe la captura y devuelve la cantidad de paquetes escritos."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    writer = PcapNgWriter(str(path)) if fmt == "pcapng" else PcapWriter(str(path), linktype=1)
    count = 0
    try:
        for offset, pkt in build_scenario(seed):
            pkt.time = BASE_TS + offset
            writer.write(pkt)
            count += 1

        if target_mb > 0:
            rng = random.Random(seed + 1)
            pool = _background_pool(rng, filler)
            target = int(target_mb * 1024 * 1024)
            t_us = int((SCENARIO_DURATION + 1) * 1_000_000)
            written = path.stat().st_size if path.exists() else 0
            approx = 0
            i = 0
            while written + approx < target:
                raw = pool[i % len(pool)]
                sec, usec = divmod(t_us, 1_000_000)
                writer.write_packet(raw, sec=BASE_TS + sec, usec=usec)
                approx += len(raw) + 16
                t_us += 200  # 5000 paquetes por segundo
                i += 1
                count += 1
    finally:
        writer.close()
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="samples/synthetic.pcap", help="archivo de salida")
    parser.add_argument("--format", choices=["pcap", "pcapng"], default="pcap")
    parser.add_argument("--target-mb", type=float, default=0.0, help="inflar con tráfico de relleno hasta N MB")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument(
        "--filler", choices=["mixed", "dns"], default="mixed", help="tipo de relleno con --target-mb (dns = resolver)"
    )
    args = parser.parse_args()
    n = write_capture(args.out, args.format, args.target_mb, args.seed, args.filler)
    size_mb = Path(args.out).stat().st_size / (1024 * 1024)
    print(f"{n} paquetes escritos en {args.out} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
