import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app, duration, human_bytes, thousands


@pytest.fixture
def client(tmp_path):
    s = Settings(_env_file=None, upload_dir=str(tmp_path), max_upload_mb=1, llm_api_key="")
    return TestClient(create_app(s), raise_server_exceptions=False)


def test_index_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "Analizar una captura de red" in r.text
    assert 'data-max-bytes="1048576"' in r.text
    assert "Sin clave de LLM" in r.text


def test_report_page_renders_tables_and_charts(client, scenario_pcap):
    r = client.post("/analyze", files={"file": ("scenario.pcap", scenario_pcap.read_bytes())})
    assert r.status_code == 200
    html = r.text
    for needle in (
        "Top 10 IP por bytes",
        "Top 10 conexiones",
        "Consultas DNS más frecuentes",
        "Reglas de DNS",
        "Sitios contactados por TLS (SNI)",
        "api.example.net",
        "Reglas de TCP",
        "Posible escaneo de puertos de 10.0.0.99 hacia 10.0.0.20",
        "Conexiones periódicas de 10.0.0.44 hacia 198.51.100.77:443",
        'id="protocolChart"',
        'id="trafficChart"',
        'id="chart-data"',
        "/static/vendor/chart.umd.min.js",
        "Basado en reglas",
        "203.0.113.50",
        "requieren verificación",
    ):
        assert needle in html, needle


def test_html_errors_are_friendly(client):
    r = client.post("/analyze", files={"file": ("x.txt", b"hola")})
    assert r.status_code == 415
    assert "Solo se aceptan archivos .pcap o .pcapng" in r.text
    big = b"\xd4\xc3\xb2\xa1" + b"\x00" * (2 * 1024 * 1024)
    r = client.post("/analyze", files={"file": ("big.pcap", big)})
    assert r.status_code == 413
    assert r.headers["content-type"].startswith("text/html")


def test_user_controlled_text_is_escaped(client, scenario_pcap):
    r = client.post("/analyze", files={"file": ('<img src=x onerror="alert(1)">.pcap', scenario_pcap.read_bytes())})
    assert r.status_code == 200
    assert "<img src=x" not in r.text
    assert "&lt;img src=x" in r.text


def test_static_assets_are_served(client):
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/charts.js").status_code == 200
    vendor = client.get("/static/vendor/chart.umd.min.js")
    assert vendor.status_code == 200 and "Chart.js v4.4.1" in vendor.text[:400]


def test_format_filters():
    assert human_bytes(512) == "512 B"
    assert human_bytes(1536) == "1,5 KB"
    assert thousands(1234567) == "1.234.567"
    assert duration(42) == "42,0 s"
    assert duration(125) == "2 min 5 s"
    assert duration(7322) == "2 h 2 min"


def test_startup_preloads_the_suffix_list(tmp_path, monkeypatch):
    import threading

    from app import main

    loaded = threading.Event()
    monkeypatch.setattr(main, "warm_up_dns_rules", loaded.set)
    s = Settings(_env_file=None, upload_dir=str(tmp_path), llm_api_key="")
    with TestClient(create_app(s)) as c:
        assert c.get("/health").status_code == 200
        assert loaded.wait(timeout=10), "la app no precargó la Public Suffix List al arrancar"
