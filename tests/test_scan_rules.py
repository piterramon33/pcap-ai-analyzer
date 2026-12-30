import pytest

from app import scan_rules as S
from app.metrics import SynTracker, accumulate
from app.parser import TCP_ACK, TCP_SYN, PacketRecord, iter_packets

SYN, SYN_ACK = TCP_SYN, TCP_SYN | TCP_ACK


def tcp(ts, src, dst, sport, dport, flags=SYN):
    return PacketRecord(ts=ts, length=60, proto="TCP", src=src, dst=dst, sport=sport, dport=dport, tcp_flags=flags)


def tracker(records):
    t = SynTracker()
    for rec in records:
        t.add(rec)
    return t


def scan(n_ports, step=0.1, src="10.0.0.1", dst="10.0.0.2", start=0.0):
    return [tcp(start + i * step, src, dst, 61000, 1000 + i) for i in range(n_ports)]


# --- Escenario sintético ----------------------------------------------------


@pytest.fixture(scope="module")
def scenario_findings(scenario_pcap):
    acc = accumulate(iter_packets(scenario_pcap))
    assert not acc.syns.truncated
    return S.run_scan_rules(acc.syns)


def by_rule(findings, rule):
    return [f for f in findings if f["rule"] == rule]


def test_scenario_port_scan(scenario_findings, synth_module):
    findings = by_rule(scenario_findings, "port_scan")
    assert len(findings) == 1  # las sesiones HTTPS y TLS normales no se marcan
    f = findings[0]
    ev = f["evidence"]
    assert (ev["source"], ev["target"]) == (synth_module.SCANNER, synth_module.SCAN_TARGET)
    assert ev["distinct_ports_in_window"] == len(synth_module.SCAN_PORTS)
    assert ev["answered_ports"] == sorted(synth_module.SCAN_OPEN_PORTS)
    assert ev["ports_answered"] == len(synth_module.SCAN_OPEN_PORTS)
    assert ev["window_seconds"] == pytest.approx((len(synth_module.SCAN_PORTS) - 1) * synth_module.SCAN_STEP)
    assert f["severity"] == "media"
    assert f["title"].startswith("Posible escaneo de puertos")


def test_scenario_beaconing(scenario_findings, synth_module):
    findings = by_rule(scenario_findings, "beaconing")
    assert len(findings) == 1  # ni el escaneo ni las sesiones TLS de CLIENT_B son periódicas
    ev = findings[0]["evidence"]
    assert ev["source"] == synth_module.BEACON_HOST
    assert ev["target"] == f"{synth_module.BEACON_DST}:{synth_module.BEACON_PORT}"
    assert ev["connections"] == synth_module.BEACON_COUNT
    assert ev["median_interval_seconds"] == pytest.approx(synth_module.BEACON_PERIOD, abs=2 * synth_module.BEACON_JITTER)
    assert ev["regular_intervals"] == f"{synth_module.BEACON_COUNT - 1} de {synth_module.BEACON_COUNT - 1}"
    assert findings[0]["severity"] == "baja"


# --- Bordes de la regla --------------------------------------------------------


def test_threshold_edge():
    assert S.run_scan_rules(tracker(scan(S.SCAN_MIN_PORTS - 1))) == []
    assert len(S.run_scan_rules(tracker(scan(S.SCAN_MIN_PORTS)))) == 1


def test_many_connections_to_the_same_port_are_not_a_scan():
    # Un navegador abre muchas conexiones al 443 con puertos de origen distintos.
    recs = [tcp(i * 0.05, "10.0.0.1", "192.0.2.10", 40000 + i, 443) for i in range(200)]
    assert S.run_scan_rules(tracker(recs)) == []


def test_a_few_answered_services_are_not_a_scan():
    recs = []
    for i, port in enumerate((22, 80, 443, 3306, 8080)):
        recs += [tcp(i, "10.0.0.1", "10.0.0.2", 50000 + i, port), tcp(i + 0.01, "10.0.0.2", "10.0.0.1", port, 50000 + i, SYN_ACK)]
    assert S.run_scan_rules(tracker(recs)) == []


def test_slow_scan_outside_the_window_is_not_flagged():
    step = S.SCAN_WINDOW_SECONDS / (S.SCAN_MIN_PORTS - 2)  # nunca entran 25 puertos en 60 s
    assert S.run_scan_rules(tracker(scan(S.SCAN_MIN_PORTS * 2, step=step))) == []


def test_ports_to_different_targets_are_counted_apart():
    recs = scan(20, dst="10.0.0.2") + scan(20, dst="10.0.0.3")
    assert S.run_scan_rules(tracker(recs)) == []


def test_large_scan_is_high_severity_and_examples_are_capped():
    findings = S.run_scan_rules(tracker(scan(S.SCAN_HIGH_PORTS, step=0.01)))
    assert findings[0]["severity"] == "alta"
    assert len(findings[0]["evidence"]["example_ports"]) == S.MAX_PORT_EXAMPLES


def test_syn_acks_for_other_ports_do_not_count_as_answers():
    recs = scan(30) + [tcp(5.0, "10.0.0.2", "10.0.0.1", 9999, 61000, SYN_ACK)]
    assert S.run_scan_rules(tracker(recs))[0]["evidence"]["ports_answered"] == 0


# --- Conexiones periódicas ------------------------------------------------------


def beacon(times, src="10.0.0.5", dst="203.0.113.9", port=443):
    return [tcp(t, src, dst, 50000 + i, port) for i, t in enumerate(times)]


def beacons(findings):
    return [f for f in findings if f["rule"] == "beaconing"]


def test_beacon_threshold_edge():
    assert beacons(S.run_scan_rules(tracker(beacon([i * 30.0 for i in range(S.BEACON_MIN_CONNECTIONS - 1)])))) == []
    assert len(beacons(S.run_scan_rules(tracker(beacon([i * 30.0 for i in range(S.BEACON_MIN_CONNECTIONS)]))))) == 1


def test_one_missed_beacon_is_still_regular():
    times = [i * 60.0 for i in range(11) if i != 5]  # falta una conexión: un intervalo doble de 9
    f = beacons(S.run_scan_rules(tracker(beacon(times))))[0]
    assert f["evidence"]["regular_intervals"] == "8 de 9"


def test_irregular_connections_are_not_periodic():
    times = [0, 3, 20, 24, 60, 61.5, 90, 140, 145, 200]
    assert beacons(S.run_scan_rules(tracker(beacon(times)))) == []


def test_fast_bursts_are_not_periodic():
    # Un navegador que abre muchas conexiones seguidas al mismo servidor.
    assert beacons(S.run_scan_rules(tracker(beacon([i * 0.5 for i in range(30)])))) == []


def test_retransmitted_syns_do_not_break_the_pattern():
    recs = []
    for i in range(10):
        recs.append(tcp(i * 30.0, "10.0.0.5", "203.0.113.9", 50000 + i, 443))
        recs.append(tcp(i * 30.0 + 1.0, "10.0.0.5", "203.0.113.9", 50000 + i, 443))  # retransmisión
    f = beacons(S.run_scan_rules(tracker(recs)))[0]
    assert f["evidence"]["connections"] == 10 and f["evidence"]["regular_intervals"] == "9 de 9"


def test_many_beacons_are_medium_severity():
    times = [i * 10.0 for i in range(S.BEACON_MEDIUM_CONNECTIONS)]
    assert beacons(S.run_scan_rules(tracker(beacon(times))))[0]["severity"] == "media"


def test_port_scan_is_not_a_beacon():
    assert beacons(S.run_scan_rules(tracker(scan(200, step=3.0)))) == []
