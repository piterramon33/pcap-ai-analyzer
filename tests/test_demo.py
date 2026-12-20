"""Modo demo: límites, elección de IA, ejemplo y enlaces detrás de un proxy."""

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app.llm_report as llm_report
from app.config import Settings
from app.demo import MAX_TRACKED_CLIENTS, DailyBudget, RateLimiter, client_key
from app.main import create_app

REPLY = {"resumen": "Posible anomalía.", "hallazgos": [], "limitaciones": "-"}


class Clock:
    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


def demo_client(tmp_path, **overrides):
    values = {"upload_dir": str(tmp_path), "demo_mode": True, "llm_api_key": "", **overrides}
    return TestClient(create_app(Settings(_env_file=None, **values)))


@pytest.fixture
def llm_calls(monkeypatch):
    """Cliente LLM falso que cuenta llamadas."""
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        message = SimpleNamespace(content=json.dumps(REPLY))
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])

    fake = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setattr(llm_report, "_make_client", lambda _settings: fake)
    return calls


def analyze(client, pcap, use_ai=None, **kwargs):
    data = {} if use_ai is None else {"use_ai": use_ai}
    return client.post("/api/analyze", files={"file": ("s.pcap", pcap.read_bytes())}, data=data, **kwargs)


# --- Contadores ---------------------------------------------------------------


def test_daily_budget_runs_out_and_resets_next_day():
    clock = Clock(now=86_400 * 10 + 5)
    budget = DailyBudget(2, clock)
    assert [budget.try_spend() for _ in range(3)] == [True, True, False]
    clock.now = 86_400 * 11
    assert budget.try_spend()


def test_rate_limiter_sliding_window_is_per_client():
    clock = Clock()
    limiter = RateLimiter(2, clock)
    assert limiter.retry_after("a") == 0
    clock.now = 600
    assert limiter.retry_after("a") == 0
    assert limiter.retry_after("a") == 3000  # falta que venza el primer intento
    assert limiter.retry_after("b") == 0
    clock.now = 3600
    assert limiter.retry_after("a") == 0


def test_rate_limiter_memory_is_bounded():
    limiter = RateLimiter(1, Clock())
    for i in range(MAX_TRACKED_CLIENTS + 50):
        limiter.retry_after(f"c{i}")
    assert len(limiter._hits) <= MAX_TRACKED_CLIENTS


@pytest.mark.parametrize(
    ("xff", "hops", "expected"),
    [
        (b"1.1.1.1, 203.0.113.7", 0, "10.0.0.1"),  # sin proxies de confianza se ignora
        (b"1.1.1.1, 203.0.113.7", 1, "203.0.113.7"),  # 1.1.1.1 lo inventó el cliente
        (b"1.1.1.1, 203.0.113.7, 10.0.0.9", 2, "203.0.113.7"),
        (b"2001:db8:1:2:aaaa::1", 1, "2001:db8:1:2::/64"),
        (b"", 1, "10.0.0.1"),
    ],
)
def test_client_key(xff, hops, expected):
    scope = {"client": ("10.0.0.1", 1234), "headers": [(b"x-forwarded-for", xff)]}
    assert client_key(scope, hops) == expected


# --- Aplicación en modo demo --------------------------------------------------


def test_rate_limit_returns_429_in_html_and_json(tmp_path, scenario_pcap):
    client = demo_client(tmp_path, demo_analyses_per_hour=1)
    assert analyze(client, scenario_pcap).status_code == 200
    r = analyze(client, scenario_pcap)
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) > 0
    assert "límite de análisis por hora" in r.json()["detail"]
    r = client.post("/analyze", files={"file": ("s.pcap", b"x")})
    assert r.status_code == 429 and r.headers["content-type"].startswith("text/html")
    assert client.get("/").status_code == 200  # navegar no está limitado


def test_spoofed_forwarded_for_does_not_bypass_limit(tmp_path, scenario_pcap):
    client = demo_client(tmp_path, demo_analyses_per_hour=1, demo_trusted_proxy_hops=1)
    first = analyze(client, scenario_pcap, headers={"x-forwarded-for": "1.1.1.1, 203.0.113.7"})
    second = analyze(client, scenario_pcap, headers={"x-forwarded-for": "2.2.2.2, 203.0.113.7"})
    assert (first.status_code, second.status_code) == (200, 429)


def test_hop_count_is_logged_once_without_ips(tmp_path, scenario_pcap, caplog):
    client = demo_client(tmp_path)
    for _ in range(2):
        analyze(client, scenario_pcap, headers={"x-forwarded-for": "203.0.113.7, 10.0.0.9"})
    lines = [r.getMessage() for r in caplog.records if "X-Forwarded-For" in r.getMessage()]
    assert len(lines) == 1 and "2 entradas" in lines[0]
    assert "203.0.113.7" not in caplog.text


def test_llm_is_called_only_if_visitor_opts_in(tmp_path, scenario_pcap, llm_calls):
    client = demo_client(tmp_path, llm_api_key="clave-falsa")
    report = analyze(client, scenario_pcap).json()["report"]
    assert report["source"] == "reglas" and "Elegiste no usar IA" in report["error"]
    assert llm_calls == []
    assert analyze(client, scenario_pcap, use_ai="true").json()["report"]["source"] == "llm"
    assert len(llm_calls) == 1


def test_exhausted_daily_budget_falls_back_to_rules(tmp_path, scenario_pcap, llm_calls):
    client = demo_client(tmp_path, llm_api_key="clave-falsa", demo_daily_llm_reports=1)
    assert analyze(client, scenario_pcap, use_ai="true").json()["report"]["source"] == "llm"
    report = analyze(client, scenario_pcap, use_ai="true").json()["report"]
    assert report["source"] == "reglas" and "tope diario" in report["error"]
    assert report["hallazgos"]
    assert len(llm_calls) == 1


def test_demo_uses_smaller_limits_and_hides_api_docs(tmp_path, scenario_pcap):
    client = demo_client(tmp_path, max_upload_mb=100, demo_max_upload_mb=1, demo_max_packets=100)
    big = b"\xd4\xc3\xb2\xa1" + b"\x00" * (2 * 1024 * 1024)
    r = client.post("/api/analyze", files={"file": ("big.pcap", big)})
    assert r.status_code == 413 and "1 MB" in r.json()["detail"]
    body = analyze(client, scenario_pcap).json()
    assert body["capture"]["packets"] == 100 and body["partial"] is True
    assert client.get("/docs").status_code == client.get("/openapi.json").status_code == 404


def test_demo_notice_and_ai_option(tmp_path):
    html = demo_client(tmp_path, llm_api_key="clave-falsa").get("/").text
    assert "Demo pública" in html
    assert 'name="use_ai"' in html and "checked" not in html


def test_outside_demo_nothing_changes(tmp_path, scenario_pcap, llm_calls):
    client = demo_client(tmp_path, demo_mode=False, llm_api_key="clave-falsa", demo_analyses_per_hour=0)
    html = client.get("/").text
    assert "Demo pública" not in html and 'name="use_ai"' not in html
    assert analyze(client, scenario_pcap).json()["report"]["source"] == "llm"  # sin marcar nada
    assert client.get("/docs").status_code == 200


# --- Ejemplo y enlaces ----------------------------------------------------------


def test_example_never_calls_the_llm(tmp_path, llm_calls):
    client = demo_client(tmp_path, llm_api_key="clave-falsa", demo_analyses_per_hour=0)
    r = client.get("/ejemplo")
    assert r.status_code == 200
    for needle in ("Captura sintética de ejemplo", "Generado por LLM", "10.0.0.66", 'id="trafficChart"'):
        assert needle in r.text, needle
    assert "ya fue borrado" not in r.text
    assert llm_calls == []


def test_links_are_relative_so_https_proxies_work(tmp_path):
    client = demo_client(tmp_path)
    for page in ("/", "/ejemplo"):
        html = client.get(page).text
        assert "http://testserver" not in html, page
        assert 'href="/static/style.css"' in html, page
