"""Lectura en streaming de capturas .pcap y .pcapng.

Estrategia (ver README, sección "Por qué Scapy"):

* Scapy (`RawPcapReader`) lee el contenedor: detecta pcap o pcapng, la
  endianness, la resolución de timestamps y el linktype de cada interfaz.
  Devuelve los bytes de cada paquete sin disecarlos, de a uno, así que la
  memoria no crece con el tamaño del archivo.
* Las cabeceras Ethernet/VLAN, IPv4/IPv6 y TCP/UDP se decodifican con
  `struct`: son campos fijos y es mucho más rápido que construir un objeto
  `Packet` por paquete.
* En los paquetes del puerto 53 se leen a mano la cabecera DNS (QR, RCODE) y
  la primera pregunta. Si el nombre usa compresión, se delega en el disector
  DNS de Scapy. Así una captura de un resolver, casi toda DNS, no se vuelve
  lenta (ver el benchmark en el README).
* En TCP se guardan los flags (para la regla de escaneo de puertos) y, si el
  segmento empieza con un ClientHello de TLS, el nombre del servidor (SNI),
  que viaja sin cifrar. Solo se mira el primer segmento: un ClientHello
  partido en varios segmentos, el SNI cifrado (ECH) o QUIC quedan afuera.
"""

from __future__ import annotations

import logging
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.error import Scapy_Exception  # noqa: E402
from scapy.layers.dns import DNS  # noqa: E402
from scapy.utils import RawPcapNgReader, RawPcapReader  # noqa: E402

PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

# Linktypes soportados (https://www.tcpdump.org/linktypes.html)
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276

ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_ARP = 0x0806
ETH_VLAN = {0x8100, 0x88A8, 0x9100}

IP_PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 132: "SCTP"}
IPV6_EXT_HEADERS = {0, 43, 60}  # hop-by-hop, routing, destination options
DNS_PORT = 53

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10
TLS_HANDSHAKE = 0x16
TLS_CLIENT_HELLO = 0x01
TLS_EXT_SERVER_NAME = 0x0000
MAX_SNI_LENGTH = 253


class CaptureFormatError(ValueError):
    """El archivo no es una captura pcap/pcapng válida."""


def detect_format(header: bytes) -> str | None:
    """Devuelve 'pcap', 'pcapng' o None según los magic bytes."""
    magic = header[:4]
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    return None


@dataclass(slots=True)
class DnsMessage:
    qname: str
    qtype: int
    is_response: bool
    rcode: int


@dataclass(slots=True)
class PacketRecord:
    ts: float
    length: int  # bytes en el cable (wirelen / orig_len)
    proto: str
    src: str | None = None
    dst: str | None = None
    sport: int | None = None
    dport: int | None = None
    dns: DnsMessage | None = None
    tcp_flags: int | None = None
    tls_client_hello: bool = False
    sni: str | None = None


def parse_client_hello_sni(payload: bytes) -> str | None:
    """Devuelve el SNI de un registro TLS que empieza con un ClientHello, o None.

    Recorre el registro según RFC 8446 (sección 4.1.2) con control de límites en
    cada campo: un ClientHello truncado o malformado devuelve None, nunca falla.
    """
    n = len(payload)
    # registro (5) + tipo de handshake (1) + longitud (3) + versión (2) + random (32)
    off = 5 + 1 + 3 + 2 + 32
    if n < off + 1:
        return None
    off += 1 + payload[off]  # session id
    if off + 2 > n:
        return None
    off += 2 + struct.unpack_from("!H", payload, off)[0]  # cipher suites
    if off + 1 > n:
        return None
    off += 1 + payload[off]  # métodos de compresión
    if off + 2 > n:
        return None
    end = min(n, off + 2 + struct.unpack_from("!H", payload, off)[0])
    off += 2
    while off + 4 <= end:
        ext_type, ext_len = struct.unpack_from("!HH", payload, off)
        off += 4
        if ext_type == TLS_EXT_SERVER_NAME:
            # lista (2) + tipo de nombre (1, 0 = host_name) + longitud (2) + nombre
            if off + 5 > end or payload[off + 2] != 0:
                return None
            name_len = struct.unpack_from("!H", payload, off + 3)[0]
            raw = payload[off + 5 : off + 5 + name_len]
            if len(raw) != name_len or not 0 < name_len <= MAX_SNI_LENGTH:
                return None
            try:
                name = raw.decode("ascii").rstrip(".").lower()
            except UnicodeDecodeError:
                return None
            return name if name and name.isprintable() and " " not in name else None
        off += ext_len
    return None


def _parse_dns(payload: bytes) -> DnsMessage | None:
    """Lee cabecera y primera pregunta a mano; Scapy solo si hay compresión en la pregunta."""
    if len(payload) < 12:
        return None
    flags, qdcount = struct.unpack_from("!HH", payload, 2)
    if qdcount == 0:
        return None
    labels: list[bytes] = []
    off = 12
    while True:
        if off >= len(payload):
            return None  # nombre truncado
        length = payload[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0:  # puntero de compresión u otro tipo de etiqueta: caso raro
            return _parse_dns_scapy(payload)
        end = off + 1 + length
        if end > len(payload):
            return None
        labels.append(payload[off + 1 : end])
        off = end
    if off + 2 > len(payload) or not labels:
        return None
    qname = b".".join(labels).decode("utf-8", "replace").lower()
    return DnsMessage(
        qname=qname,
        qtype=struct.unpack_from("!H", payload, off)[0],
        is_response=bool(flags >> 15),
        rcode=flags & 0x0F,
    )


def _parse_dns_scapy(payload: bytes) -> DnsMessage | None:
    try:
        msg = DNS(payload)
    except Exception:  # noqa: BLE001 - un paquete malformado no debe cortar el análisis
        return None
    questions = msg.qd if msg.qd is not None else []
    if not isinstance(questions, list):  # compatibilidad con Scapy < 2.6
        questions = [questions]
    if not questions:
        return None
    q = questions[0]
    raw_name = q.qname if isinstance(q.qname, bytes) else str(q.qname).encode()
    qname = raw_name.decode("utf-8", "replace").rstrip(".").lower()
    if not qname:
        return None
    return DnsMessage(qname=qname, qtype=int(q.qtype), is_response=bool(msg.qr), rcode=int(msg.rcode))


def _l3_offset(data: bytes, linktype: int) -> tuple[int | None, int]:
    """Devuelve (ethertype, offset de la cabecera de red)."""
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None, 0
        (ethertype,) = struct.unpack_from("!H", data, 12)
        off = 14
        while ethertype in ETH_VLAN and len(data) >= off + 4:
            (ethertype,) = struct.unpack_from("!H", data, off + 2)
            off += 4
        return ethertype, off
    if linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        if not data:
            return None, 0
        version = data[0] >> 4
        return (ETH_IPV4 if version == 4 else ETH_IPV6 if version == 6 else None), 0
    if linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None, 0
        return struct.unpack_from("!H", data, 14)[0], 16
    if linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None, 0
        return struct.unpack_from("!H", data, 0)[0], 20
    if linktype == LINKTYPE_NULL:
        if len(data) < 4:
            return None, 0
        family = struct.unpack_from("<I", data, 0)[0]
        if family > 0xFFFF:  # escrito en big endian
            family = struct.unpack_from(">I", data, 0)[0]
        if family == 2:
            return ETH_IPV4, 4
        if family in (10, 24, 28, 30):
            return ETH_IPV6, 4
        return None, 4
    return None, 0


def decode_packet(data: bytes, linktype: int, ts: float, wirelen: int) -> PacketRecord:
    """Decodifica las cabeceras de un paquete crudo en un PacketRecord."""
    rec = PacketRecord(ts=ts, length=wirelen, proto="Otro")
    ethertype, off = _l3_offset(data, linktype)
    if ethertype == ETH_ARP:
        rec.proto = "ARP"
        return rec

    fragmented = False
    if ethertype == ETH_IPV4:
        if len(data) < off + 20 or data[off] >> 4 != 4:
            rec.proto = "IPv4"
            return rec
        ihl = (data[off] & 0x0F) * 4
        proto_num = data[off + 9]
        rec.src = socket.inet_ntoa(data[off + 12 : off + 16])
        rec.dst = socket.inet_ntoa(data[off + 16 : off + 20])
        fragmented = (struct.unpack_from("!H", data, off + 6)[0] & 0x1FFF) != 0
        l4 = off + ihl
    elif ethertype == ETH_IPV6:
        if len(data) < off + 40:
            rec.proto = "IPv6"
            return rec
        proto_num = data[off + 6]
        rec.src = socket.inet_ntop(socket.AF_INET6, data[off + 8 : off + 24])
        rec.dst = socket.inet_ntop(socket.AF_INET6, data[off + 24 : off + 40])
        l4 = off + 40
        while proto_num in IPV6_EXT_HEADERS and len(data) >= l4 + 2:
            proto_num, ext_len = data[l4], data[l4 + 1]
            l4 += (ext_len + 1) * 8
        if proto_num == 44 and len(data) >= l4 + 8:  # cabecera de fragmento
            proto_num = data[l4]
            fragmented = (struct.unpack_from("!H", data, l4 + 2)[0] >> 3) != 0
            l4 += 8
    else:
        return rec

    rec.proto = IP_PROTO_NAMES.get(proto_num, f"IP-{proto_num}")
    if fragmented or proto_num not in (6, 17) or len(data) < l4 + 8:
        return rec

    rec.sport, rec.dport = struct.unpack_from("!HH", data, l4)
    is_dns = DNS_PORT in (rec.sport, rec.dport)
    if proto_num == 17:
        if is_dns:
            rec.dns = _parse_dns(data[l4 + 8 :])
        return rec

    if len(data) < l4 + 14:
        return rec
    rec.tcp_flags = data[l4 + 13]
    data_off = (data[l4 + 12] >> 4) * 4
    if data_off < 20:
        return rec
    p = l4 + data_off
    if is_dns:  # DNS sobre TCP: prefijo de 2 bytes de longitud
        rec.dns = _parse_dns(data[p + 2 :])
    elif len(data) > p + 5 and data[p] == TLS_HANDSHAKE and data[p + 1] == 0x03 and data[p + 5] == TLS_CLIENT_HELLO:
        rec.tls_client_hello = True
        rec.sni = parse_client_hello_sni(data[p:])
    return rec


def iter_packets(path: str | Path, max_packets: int | None = None) -> Iterator[PacketRecord]:
    """Itera los paquetes de una captura sin cargarla entera en memoria."""
    path = Path(path)
    # Abrimos el archivo nosotros y le pasamos el objeto a Scapy: si Scapy falla
    # al reconocer el formato no cierra lo que abrió, y en Windows un handle
    # abierto impide borrar el archivo subido.
    fh = path.open("rb")
    try:
        if detect_format(fh.read(4)) is None:
            raise CaptureFormatError("El archivo no tiene la firma de un .pcap ni de un .pcapng.")
        fh.seek(0)
        try:
            reader = RawPcapReader(fh)
        except (Scapy_Exception, EOFError, OSError, struct.error) as exc:
            raise CaptureFormatError(f"No se pudo leer la captura: {exc}") from exc
        yield from _iter_reader(reader, max_packets)
    finally:
        fh.close()


def _iter_reader(reader, max_packets: int | None) -> Iterator[PacketRecord]:
    try:
        is_ng = isinstance(reader, RawPcapNgReader)
        divisor = 1e9 if getattr(reader, "nano", False) else 1e6
        count = 0
        while max_packets is None or count < max_packets:
            try:
                data, meta = reader._read_packet()  # noqa: SLF001 - API cruda de Scapy, sin disección
            except EOFError:
                break
            except (Scapy_Exception, struct.error) as exc:
                raise CaptureFormatError(f"Captura dañada cerca del paquete {count + 1}: {exc}") from exc
            if is_ng:
                linktype = meta.linktype
                ts = ((meta.tshigh << 32) + meta.tslow) / meta.tsresol if meta.tshigh is not None else 0.0
                wirelen = meta.wirelen
            else:
                linktype = reader.linktype
                ts = meta.sec + meta.usec / divisor
                wirelen = meta.wirelen
            count += 1
            yield decode_packet(data, linktype, ts, wirelen or len(data))
    finally:
        reader.close()
