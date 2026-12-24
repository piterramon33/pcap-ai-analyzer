import pytest

from app import dns_rules as R
from app.metrics import DnsEvent, compute_metrics
from app.parser import iter_packets


def q(ts, name, client="10.0.0.1"):
    return DnsEvent(ts=ts, client=client, qname=name, is_response=False, rcode=0)


def resp(ts, name, rcode=0, client="10.0.0.1"):
    return DnsEvent(ts=ts, client=client, qname=name, is_response=True, rcode=rcode)


@pytest.fixture(scope="module")
def scenario_findings(scenario_pcap):
    _, events = compute_metrics(iter_packets(scenario_pcap))
    return R.run_dns_rules(events)


def by_rule(findings, rule):
    return [f for f in findings if f["rule"] == rule]


# --- Escenario sintético completo: un positivo y un negativo por regla ------


def test_scenario_long_domain(scenario_findings, synth_module):
    found = by_rule(scenario_findings, "long_domain")
    assert len(found) == 1  # NOT_LONG_DOMAIN no se marca
    ev = found[0]["evidence"]
    assert ev["base_domain"] == synth_module.LONG_DOMAIN_BASE
    assert ev["distinct_long_names"] == synth_module.LONG_DOMAIN_COUNT
    assert ev["clients"] == [synth_module.TUNNEL_HOST]
    assert found[0]["severity"] == "media"


def test_scenario_nxdomain(scenario_findings, synth_module):
    found = by_rule(scenario_findings, "nxdomain_rate")
    assert [f["evidence"]["client"] for f in found] == [synth_module.DGA_HOST]  # CLIENT_A (10 %) no
    ev = found[0]["evidence"]
    assert ev["responses"] == synth_module.DGA_QUERIES
    assert ev["nxdomain"] == synth_module.DGA_NXDOMAIN
    assert ev["nxdomain_rate"] == pytest.approx(0.8)
    assert found[0]["severity"] == "media"


def test_scenario_burst(scenario_findings, synth_module):
    found = by_rule(scenario_findings, "query_burst")
    assert [f["evidence"]["base_domain"] for f in found] == [synth_module.BURST_DOMAIN]  # www.example.com no
    ev = found[0]["evidence"]
    assert ev["queries_in_window"] == synth_module.BURST_QUERIES
    assert ev["window_seconds"] <= synth_module.BURST_SPAN
    assert ev["unique_ratio"] == 1.0
    assert found[0]["severity"] == "alta"


def test_findings_sorted_by_severity(scenario_findings):
    order = [R.SEVERITY_ORDER[f["severity"]] for f in scenario_findings]
    assert order == sorted(order)


def test_every_finding_explains_itself(scenario_findings):
    for f in scenario_findings:
        assert f["explanation"]
        assert f["title"].startswith(("Posibles", "Alta", "Ráfaga"))
        assert f["severity"] in {"baja", "media", "alta"}


# --- Regla 1: dominios largos ------------------------------------------------


def test_long_domain_thresholds():
    assert R.is_long_domain("a" * 40 + ".example")  # etiqueta de 40
    assert not R.is_long_domain("a" * 39 + ".example")
    name_60 = "abc." * 14 + "test"  # 60 caracteres, etiquetas cortas
    assert len(name_60) == 60 and R.is_long_domain(name_60)
    assert not R.is_long_domain(name_60[1:])


def test_long_domain_responses_are_ignored():
    long_name = "x" * 45 + ".example.com"
    assert R.detect_long_domains([resp(1, long_name)]) == []
    found = R.detect_long_domains([q(1, long_name)])
    assert found[0].severity == "baja"  # un solo nombre


# --- Regla 2: NXDOMAIN ---------------------------------------------------------


def test_nxdomain_needs_minimum_responses():
    events = [resp(i, f"n{i}.test", rcode=3) for i in range(R.NXDOMAIN_MIN_RESPONSES - 1)]
    assert R.detect_nxdomain_rate(events) == []  # 100 % pero muy pocas respuestas


def test_nxdomain_threshold_boundary():
    n = 10
    at_threshold = [resp(i, f"n{i}.test", rcode=3 if i < 3 else 0) for i in range(n)]  # 30 %
    below = [resp(i, f"n{i}.test", rcode=3 if i < 2 else 0) for i in range(n)]  # 20 %
    found = R.detect_nxdomain_rate(at_threshold)
    assert len(found) == 1 and found[0].severity == "baja"
    assert R.detect_nxdomain_rate(below) == []


def test_nxdomain_is_per_client():
    noisy = [resp(i, f"n{i}.test", rcode=3, client="10.0.0.9") for i in range(10)]
    quiet = [resp(i, "ok.example", client="10.0.0.8") for i in range(50)]
    found = R.detect_nxdomain_rate(noisy + quiet)
    assert [f.evidence["client"] for f in found] == ["10.0.0.9"]


# --- Regla 3: ráfagas ------------------------------------------------------------


def test_burst_window_boundary():
    inside = [q(i * (R.BURST_WINDOW_SECONDS / (R.BURST_MIN_QUERIES - 1)), "a.example.com") for i in range(R.BURST_MIN_QUERIES)]
    assert len(R.detect_query_bursts(inside)) == 1
    spread = [q(i * 1.0, "a.example.com") for i in range(R.BURST_MIN_QUERIES)]  # 19 s en total
    assert R.detect_query_bursts(spread) == []


def test_burst_groups_by_base_domain_and_rates_repeats_lower():
    repeated = [q(i * 0.1, "cdn.example.com") for i in range(25)]  # mismo nombre siempre
    found = R.detect_query_bursts(repeated)
    assert found[0].severity == "media"
    assert found[0].evidence["distinct_names_in_window"] == 1
    sub = [q(i * 0.1, f"s{i}.example.com") for i in range(25)]
    found = R.detect_query_bursts(sub)
    assert found[0].evidence["base_domain"] == "example.com"
    assert found[0].severity == "alta"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("www.example.com", "example.com"),
        ("example.com", "example.com"),
        ("a.b.c.example.org.", "example.org"),
        ("www.bbc.co.uk", "bbc.co.uk"),
        ("mail.empresa.com.ar", "empresa.com.ar"),
        ("localhost", "localhost"),
        # Public Suffix List, sección privada: cada usuario del servicio es un dominio aparte.
        ("x.y.user1.github.io", "user1.github.io"),
        ("foo.blogspot.com", "foo.blogspot.com"),
        ("WWW.Example.COM", "example.com"),
        ("co.uk", "co.uk"),  # ya es un sufijo público: se devuelve tal cual
        ("burst.example", "burst.example"),  # TLD reservado, fuera de la lista
        ("a..b.example.org", "example.org"),
        ("", ""),
        (".", ""),
    ],
)
def test_base_domain(name, expected):
    assert R.base_domain(name) == expected


def test_users_of_shared_hosting_are_not_one_burst():
    """Antes, 25 usuarios distintos de github.io se sumaban como una ráfaga a github.io."""
    events = [q(i * 0.1, f"www.user{i}.github.io") for i in range(25)]
    assert R.detect_query_bursts(events) == []
    same_user = [q(i * 0.1, f"p{i}.user1.github.io") for i in range(25)]
    assert [f.evidence["base_domain"] for f in R.detect_query_bursts(same_user)] == ["user1.github.io"]


def test_no_events_no_findings():
    assert R.run_dns_rules([]) == []
