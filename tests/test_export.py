import copy
import json
import re

import pytest
from fastapi.testclient import TestClient

from app.analysis import analyze_file
from app.config import Settings
from app.example import example_result
from app.export import code, esc, export_filename, to_markdown
from app.main import create_app


@pytest.fixture
def client(tmp_path):
    s = Settings(_env_file=None, upload_dir=str(tmp_path), max_upload_mb=1, llm_api_key="")
    return TestClient(create_app(s), raise_server_exceptions=False)


@pytest.fixture(scope="module")
def scenario_result(scenario_pcap):
    return analyze_file(scenario_pcap, "scenario.pcap")


def _section(md: str, title: str) -> str:
    start = md.index(f"## {title}")
    end = md.find("\n## ", start + 1)
    return md[start : end if end != -1 else None]


def test_markdown_has_every_section(scenario_result):
    md = to_markdown(scenario_result)
    assert md.startswith("# Informe de scenario.pcap\n")
    for title in (
        "Hallazgos de las reglas",
        "Protocolos",
        "Top 10 IP por bytes",
        "Top 10 conexiones",
        "DNS",
        "Sitios contactados por TLS (SNI)",
        "Picos de tráfico",
    ):
        assert f"\n## {title}\n" in md, title
    assert "627 paquetes" in md
    assert "| alta | Muchas consultas a un mismo dominio en poco tiempo |" in md
    assert "`api.example.net`" in md
    # Sin informe adjunto no hay sección de informe.
    assert "## Informe" not in md


def test_markdown_includes_the_llm_report():
    md = to_markdown(example_result())
    assert "## Informe escrito por LLM (gemini-3.5-flash-lite)" in md
    assert "> Captura sintética de ejemplo" in md
    assert "  - Próximo paso: " in md and "**Limitaciones:**" in md


def test_every_table_row_keeps_its_columns(scenario_result):
    for line in to_markdown(scenario_result).splitlines():
        if line.startswith("|"):
            # Una barra sin escapar dentro de una celda agregaría columnas.
            cells = re.split(r"(?<!\\)\|", line)[1:-1]
            assert len(cells) in (2, 3, 4, 5), line


def test_text_from_the_capture_cannot_inject_markdown_or_html(scenario_result):
    result = copy.deepcopy(scenario_result)
    evil = "<img src=x onerror=alert(1)>|`x`*[link](http://e.vil)\x1b[31m"
    result["file"]["name"] = evil + ".pcap"
    result["dns"]["top_queries"][0]["name"] = evil
    result["tls"]["top_sni"][0]["name"] = evil
    result["report"] = copy.deepcopy(example_result()["report"])
    result["report"]["resumen"] = evil
    result["report"]["hallazgos"][0]["titulo"] = evil
    md = to_markdown(result)
    assert "\x1b" not in md
    # Dentro de `código` el texto se muestra tal cual; afuera, todo especial va escapado.
    prose = re.sub(r"`[^`]*`", "", md)
    assert not re.search(r"(?<!\\)[<>]", prose)
    assert not re.search(r"(?<!\\)\]\(", prose)
    assert "\\<img src=x" in md
    for title in ("DNS", "Sitios contactados por TLS (SNI)"):
        rows = [l for l in _section(md, title).splitlines() if l.startswith("| `")]
        assert len(re.split(r"(?<!\\)\|", rows[0])[1:-1]) in (2, 3), rows[0]


def test_escape_helpers():
    assert esc("a_b*c|d") == r"a\_b\*c\|d"
    assert esc("ok\nsiguiente") == "ok?siguiente"
    assert code("a`b|c") == "`a'b\\|c`"


@pytest.mark.parametrize(
    "name, expected",
    [
        ("captura de prueba.PCAPNG", "informe-captura-de-prueba.md"),
        ("../../etc/passwd", "informe-etc-passwd.md"),
        ("...", "informe-captura.md"),
        ("", "informe-captura.md"),
        ("oficina.pcap", "informe-oficina.md"),
    ],
)
def test_export_filename(name, expected):
    assert export_filename(name, "md") == expected


def test_report_page_offers_both_downloads(client, scenario_pcap):
    r = client.post("/analyze", files={"file": ("oficina central.pcap", scenario_pcap.read_bytes())})
    assert r.status_code == 200
    page = r.text
    assert 'data-filename="informe-oficina-central.md"' in page
    assert 'data-filename="informe-oficina-central.json"' in page
    assert "/static/download.js" in page

    def embedded(element_id):
        match = re.search(rf'<script type="application/json" id="{element_id}">(.*?)</script>', page, re.S)
        return json.loads(match.group(1))

    markdown = embedded("report-markdown")
    assert markdown.startswith("# Informe de oficina central.pcap")
    assert "## Informe basado en reglas" in markdown
    data = embedded("report-json")
    assert data["capture"]["packets"] == 627
    assert data["report"]["source"] == "reglas"
    # Es el mismo resultado que devuelve la API.
    api = client.post("/api/analyze", files={"file": ("oficina central.pcap", scenario_pcap.read_bytes())}).json()
    assert data.keys() == api.keys()


def test_example_page_offers_downloads(client):
    page = client.get("/ejemplo").text
    assert 'data-filename="informe-ejemplo-sintetico.md"' in page
    assert client.get("/static/download.js").status_code == 200
