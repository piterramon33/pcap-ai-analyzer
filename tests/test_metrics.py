import pytest

from app.metrics import compute_metrics
from app.parser import PacketRecord, iter_packets

ETH_IP_UDP = 14 + 20 + 8
ETH_IP_TCP = 14 + 20 + 20


@pytest.fixture(scope="module")
def metrics(scenario_pcap):
    result, _events = compute_metrics(iter_packets(scenario_pcap))
    return result


def test_packet_count_and_duration(metrics):
    assert metrics["capture"]["packets"] == 486
    assert metrics["capture"]["duration_seconds"] == pytest.approx(60.0)
    assert metrics["capture"]["start"] == "2026-01-15T12:00:00.000Z"
    assert metrics["capture"]["end"] == "2026-01-15T12:01:00.000Z"


def test_protocol_distribution(metrics):
    counts = {p["protocol"]: p["packets"] for p in metrics["protocols"]}
    # 59 pares DNS (118) + 300 del pico + 2 UDP sobre IPv6
    assert counts == {"UDP": 420, "TCP": 54, "ICMP": 8, "ARP": 2, "ICMPv6": 2}
    assert sum(p["percent_packets"] for p in metrics["protocols"]) == pytest.approx(100, abs=0.05)
    assert metrics["protocols"][0]["protocol"] == "UDP"  # ordenado por paquetes


def test_top_ips_by_bytes(metrics, synth_module):
    top = metrics["top_ips"]
    assert len(top) == 10
    peak_bytes = synth_module.PEAK_PACKETS * (ETH_IP_UDP + synth_module.PEAK_PAYLOAD)
    assert {top[0]["ip"], top[1]["ip"]} == {synth_module.BULK_HOST, synth_module.BULK_DST}
    bulk = next(t for t in top if t["ip"] == synth_module.BULK_HOST)
    assert bulk["bytes_sent"] == peak_bytes
    assert bulk["bytes_received"] == 0
    totals = [t["bytes_total"] for t in top]
    assert totals == sorted(totals, reverse=True)


def test_top_connections(metrics, synth_module):
    conns = metrics["top_connections"]
    first = conns[0]
    assert (first["protocol"], first["src"], first["sport"], first["dst"], first["dport"]) == (
        "UDP",
        synth_module.BULK_HOST,
        40000,
        synth_module.BULK_DST,
        9999,
    )
    assert first["packets"] == synth_module.PEAK_PACKETS
    https = conns[1]
    # El origen es quien abrió la conexión (SYN del cliente), y ambos sentidos se agrupan.
    assert (https["src"], https["dport"], https["protocol"]) == (synth_module.CLIENT_A, 443, "TCP")
    assert https["packets"] == 3 + 40 + 1
    assert https["bytes"] == 40 * (ETH_IP_TCP + 1400) + 4 * ETH_IP_TCP


def test_dns_summary(metrics, synth_module):
    dns = metrics["dns"]
    assert dns["queries"] == 59
    assert dns["responses"] == 59
    assert dns["nxdomain"] == 13
    assert dns["top_queries"][0] == {"name": synth_module.NORMAL_REPEATED_DOMAIN, "count": 5}


def test_traffic_peak(metrics, synth_module):
    traffic = metrics["traffic"]
    peak = traffic["peaks"][0]
    assert peak["second"] == synth_module.PEAK_SECOND
    # 300 datagramas del pico + 1 segmento HTTPS que cae en t=30.8
    assert peak["packets"] == 301
    assert peak["bytes"] == synth_module.PEAK_PACKETS * (ETH_IP_UDP + 1000) + ETH_IP_TCP + 1400
    assert peak["ratio_to_avg"] > 10
    assert traffic["bucket_seconds"] == 1
    assert len(traffic["series"]) == 61  # segundos 0..60, incluye los vacíos
    assert sum(p["bytes"] for p in traffic["series"]) == metrics["capture"]["bytes"]


def test_pcapng_gives_same_metrics(scenario_pcap, scenario_pcapng):
    a, _ = compute_metrics(iter_packets(scenario_pcap))
    b, _ = compute_metrics(iter_packets(scenario_pcapng))
    assert a == b


def test_empty_capture():
    result, events = compute_metrics([])
    assert result["capture"]["packets"] == 0
    assert result["capture"]["duration_seconds"] == 0
    assert result["traffic"]["series"] == []
    assert events == []


def test_absurd_timestamps_do_not_hang():
    """Un paquete con ts=0 junto a fechas reales no debe recorrer 1.700 millones de segundos."""
    import time

    recs = [
        PacketRecord(ts=0.0, length=60, proto="UDP", src="10.0.0.1", dst="10.0.0.2", sport=1, dport=2),
        PacketRecord(ts=1.7e9, length=60, proto="UDP", src="10.0.0.1", dst="10.0.0.2", sport=1, dport=2),
        PacketRecord(ts=2.0**40, length=60, proto="UDP", src="10.0.0.1", dst="10.0.0.2", sport=1, dport=2),
    ]
    t0 = time.perf_counter()
    result, _ = compute_metrics(recs)
    assert time.perf_counter() - t0 < 2
    assert len(result["traffic"]["series"]) <= 600
    assert sum(p["bytes"] for p in result["traffic"]["series"]) == 180
    assert result["capture"]["start"] == "1970-01-01T00:00:00.000Z"
    assert result["capture"]["end"] is None  # fuera de rango: no explota


def test_unordered_timestamps_and_downsampling():
    recs = [PacketRecord(ts=t, length=100, proto="UDP", src="10.0.0.1", dst="10.0.0.2", sport=1, dport=2) for t in (5000.0, 1000.0, 3000.0)]
    result, _ = compute_metrics(recs)
    assert result["capture"]["duration_seconds"] == 4000
    traffic = result["traffic"]
    assert traffic["bucket_seconds"] > 1
    assert len(traffic["series"]) <= 600
    assert sum(p["bytes"] for p in traffic["series"]) == 300
