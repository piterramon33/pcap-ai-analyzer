import struct

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Raw

from app.parser import (
    LINKTYPE_ETHERNET,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_RAW,
    CaptureFormatError,
    decode_packet,
    detect_format,
    iter_packets,
    parse_client_hello_sni,
)


def test_detect_format_magic_bytes():
    assert detect_format(b"\xd4\xc3\xb2\xa1rest") == "pcap"
    assert detect_format(b"\x4d\x3c\xb2\xa1") == "pcap"  # nanosegundos
    assert detect_format(b"\x0a\x0d\x0d\x0a") == "pcapng"
    assert detect_format(b"PK\x03\x04") is None
    assert detect_format(b"") is None


def test_reads_pcap_and_pcapng_identically(scenario_pcap, scenario_pcapng, synth_module):
    a = list(iter_packets(scenario_pcap))
    b = list(iter_packets(scenario_pcapng))
    assert len(a) == len(b) == len(synth_module.build_scenario())
    assert [(r.proto, r.src, r.dst, r.sport, r.dport, r.length) for r in a] == [
        (r.proto, r.src, r.dst, r.sport, r.dport, r.length) for r in b
    ]
    assert a[0].ts == pytest.approx(synth_module.BASE_TS)
    assert b[-1].ts == pytest.approx(synth_module.BASE_TS + 60)


def test_dns_fields_are_extracted(scenario_pcap, synth_module):
    dns = [r.dns for r in iter_packets(scenario_pcap) if r.dns]
    assert len(dns) == 118  # 59 consultas + 59 respuestas
    nx = [d for d in dns if d.is_response and d.rcode == 3]
    assert len(nx) == synth_module.DGA_NXDOMAIN + synth_module.CLIENT_A_NXDOMAIN
    assert all(d.qname == d.qname.lower() and not d.qname.endswith(".") for d in dns)


def test_vlan_tagged_frame():
    raw = bytes(Ether() / Dot1Q(vlan=10) / IP(src="10.1.1.1", dst="10.1.1.2") / TCP(sport=1234, dport=80))
    rec = decode_packet(raw, LINKTYPE_ETHERNET, 1.0, len(raw))
    assert (rec.proto, rec.src, rec.dst, rec.sport, rec.dport) == ("TCP", "10.1.1.1", "10.1.1.2", 1234, 80)


def test_raw_ip_linktype():
    raw = bytes(IP(src="10.2.2.2", dst="10.3.3.3") / UDP(sport=5000, dport=6000) / Raw(b"x"))
    rec = decode_packet(raw, LINKTYPE_RAW, 1.0, len(raw))
    assert (rec.proto, rec.sport, rec.dport) == ("UDP", 5000, 6000)


def test_linux_sll_linktype():
    ip = bytes(IP(src="10.4.4.4", dst="10.5.5.5") / UDP(sport=1, dport=2))
    sll = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800)
    rec = decode_packet(sll + ip, LINKTYPE_LINUX_SLL, 1.0, len(sll + ip))
    assert (rec.proto, rec.src, rec.dst) == ("UDP", "10.4.4.4", "10.5.5.5")


def test_non_first_fragment_has_no_ports():
    raw = bytes(Ether() / IP(src="10.6.6.6", dst="10.7.7.7", proto=17, frag=100) / Raw(b"\x00" * 40))
    rec = decode_packet(raw, LINKTYPE_ETHERNET, 1.0, len(raw))
    assert rec.proto == "UDP"
    assert rec.sport is None and rec.dport is None


def test_truncated_and_garbage_frames_do_not_crash():
    full = bytes(Ether() / IP(src="10.8.8.8", dst="10.9.9.9") / TCP())
    for cut in (0, 5, 14, 20, 30):
        rec = decode_packet(full[:cut], LINKTYPE_ETHERNET, 1.0, len(full))
        assert rec.length == len(full)
    assert decode_packet(b"\xff" * 60, 9999, 1.0, 60).proto == "Otro"


def test_malformed_dns_payload_is_ignored():
    raw = bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.53") / UDP(sport=5555, dport=53) / Raw(b"\x12\x34" + b"\xff" * 20))
    rec = decode_packet(raw, LINKTYPE_ETHERNET, 1.0, len(raw))
    assert rec.proto == "UDP"  # no explota aunque el DNS sea basura


def test_manual_dns_parse_matches_scapy(scenario_pcap):
    from scapy.utils import RawPcapReader

    from app.parser import _parse_dns, _parse_dns_scapy

    checked = 0
    with RawPcapReader(str(scenario_pcap)) as reader:
        for data, _meta in reader:
            if len(data) > 42 and data[23] == 17 and 53 in struct.unpack_from("!HH", data, 34):
                payload = data[42:]
                assert _parse_dns(payload) == _parse_dns_scapy(payload)
                checked += 1
    assert checked == 118


def test_dns_compressed_question_uses_scapy_fallback():
    from app.parser import _parse_dns

    # Cabecera de respuesta NXDOMAIN + pregunta cuyo nombre es un puntero (0xC00C) a sí mismo:
    # el fallback de Scapy no debe colgarse ni explotar.
    payload = struct.pack("!HHHHHH", 1, 0x8183, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    _parse_dns(payload)  # solo importa que termine
    good = struct.pack("!HHHHHH", 1, 0x8183, 1, 0, 0, 0) + b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
    msg = _parse_dns(good)
    assert (msg.qname, msg.is_response, msg.rcode, msg.qtype) == ("www.example.com", True, 3, 1)


def test_dns_truncated_name_is_ignored():
    from app.parser import _parse_dns

    payload = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x10abc"
    assert _parse_dns(payload) is None


def test_rejects_non_capture_file(tmp_path):
    bogus = tmp_path / "not_a_capture.pcap"
    bogus.write_bytes(b"esto no es una captura" * 10)
    with pytest.raises(CaptureFormatError):
        list(iter_packets(bogus))


def test_truncated_file_does_not_crash(scenario_pcap, tmp_path):
    data = scenario_pcap.read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(data[: len(data) // 2 + 7])
    try:
        n = sum(1 for _ in iter_packets(cut))
    except CaptureFormatError:
        return
    assert 0 < n < 627


def test_max_packets_limit(scenario_pcap):
    assert sum(1 for _ in iter_packets(scenario_pcap, max_packets=10)) == 10


def _tls_frame(payload: bytes, dport: int = 443) -> bytes:
    return bytes(Ether() / IP(src="10.0.0.10", dst="192.0.2.10") / TCP(sport=50000, dport=dport, flags="PA") / Raw(payload))


def test_sni_is_extracted_from_the_scenario(scenario_pcap, synth_module):
    recs = [r for r in iter_packets(scenario_pcap) if r.tls_client_hello]
    assert len(recs) == synth_module.TLS_CLIENT_HELLOS
    # Los mismos valores que muestra tshark con tls.handshake.extensions_server_name.
    assert [(r.src, r.sport, r.sni) for r in recs] == [
        (synth_module.CLIENT_A, 50000, synth_module.SNI_CLIENT_A),
        (synth_module.CLIENT_B, 50200, synth_module.SNI_CLIENT_B),
        (synth_module.CLIENT_B, 50201, synth_module.SNI_CLIENT_B),
        (synth_module.CLIENT_B, 50202, None),
    ]


def test_sni_works_on_any_port_and_keeps_tcp_flags(synth_module):
    rec = decode_packet(_tls_frame(synth_module.client_hello("Mail.Example.ORG."), dport=8443), LINKTYPE_ETHERNET, 1.0, 0)
    assert (rec.tls_client_hello, rec.sni, rec.tcp_flags) == (True, "mail.example.org", 0x18)


def test_truncated_client_hello_never_crashes(synth_module):
    hello = synth_module.client_hello("www.example.com")
    results = set()
    for cut in range(len(hello) + 1):
        results.add(parse_client_hello_sni(hello[:cut]))
        decode_packet(_tls_frame(hello[:cut]), LINKTYPE_ETHERNET, 1.0, 0)
    assert results == {None, "www.example.com"}
    assert parse_client_hello_sni(hello) == "www.example.com"


def test_client_hello_without_sni_or_with_a_bad_name(synth_module):
    assert parse_client_hello_sni(synth_module.client_hello(None)) is None
    bad = synth_module.client_hello("aaaa.example").replace(b"aaaa", b"a\xffa\x00")
    assert parse_client_hello_sni(bad) is None


def test_non_tls_payload_is_not_a_client_hello():
    for payload in (b"GET / HTTP/1.1\r\n", b"\x17\x03\x03\x00\x10" + b"\x00" * 16, b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"):
        rec = decode_packet(_tls_frame(payload), LINKTYPE_ETHERNET, 1.0, 0)
        assert not rec.tls_client_hello and rec.sni is None


def test_dns_over_tcp_is_still_parsed():
    query = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
    raw = bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.53") / TCP(sport=5555, dport=53, flags="PA") / Raw(struct.pack("!H", len(query)) + query))
    rec = decode_packet(raw, LINKTYPE_ETHERNET, 1.0, len(raw))
    assert rec.dns is not None and rec.dns.qname == "www.example.com" and not rec.tls_client_hello
