"""Modo línea de comandos: salida de texto y JSON, códigos de salida y comodines."""

import json
import shutil

import pytest
from scapy.layers.inet import ICMP, IP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app import cli
from app.config import Settings


@pytest.fixture
def settings():
    return Settings(_env_file=None, llm_api_key="")


@pytest.fixture
def quiet_pcap(tmp_path):
    """Captura de dos pings: ninguna regla la marca."""
    path = tmp_path / "quiet.pcap"
    pkts = [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(), Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(type=0)]
    for i, p in enumerate(pkts):
        p.time = 1_700_000_000 + i
    wrpcap(str(path), pkts)
    return path


def run(capsys, argv, settings):
    code = cli.main([str(a) for a in argv], settings=settings)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_text_output_lists_metrics_and_findings(capsys, scenario_pcap, settings):
    code, out, _ = run(capsys, [scenario_pcap], settings)
    assert code == 0  # sin --fail-on, los hallazgos no cambian el código de salida
    assert "627 paquetes" in out
    assert "TLS: 4 saludos · sitios: api.example.net (2), www.example.com (1)" in out
    assert "Hallazgos de las reglas (5):" in out
    assert "[ALTA ] Ráfaga de consultas DNS a burst.example" in out
    assert "[BAJA ] Conexiones periódicas de 10.0.0.44 hacia 198.51.100.77:443" in out
    assert "Informe (basado en reglas):" in out
    assert scenario_pcap.exists()  # el archivo del usuario no se borra


def test_json_output_for_one_file_is_the_full_result(capsys, scenario_pcap, settings):
    code, out, _ = run(capsys, [scenario_pcap, "--json"], settings)
    data = json.loads(out)
    assert code == 0
    assert data["capture"]["packets"] == 627
    assert data["report"]["source"] == "reglas"
    assert {f["rule"] for f in data["scan_findings"]} == {"port_scan", "beaconing"}


def test_json_output_for_several_files_is_a_list(capsys, scenario_pcap, quiet_pcap, settings):
    _, out, _ = run(capsys, [scenario_pcap, quiet_pcap, "--json"], settings)
    data = json.loads(out)
    assert [d["file"]["name"] for d in data] == [scenario_pcap.name, "quiet.pcap"]


@pytest.mark.parametrize("level, expected", [("alta", 1), ("media", 1), ("baja", 1)])
def test_fail_on_triggers_with_findings(capsys, scenario_pcap, settings, level, expected):
    code, _, _ = run(capsys, [scenario_pcap, "--fail-on", level], settings)
    assert code == expected


def test_fail_on_passes_without_findings(capsys, quiet_pcap, settings):
    code, out, _ = run(capsys, [quiet_pcap, "--fail-on", "baja"], settings)
    assert code == 0
    assert "Las reglas no marcaron hallazgos." in out


def test_missing_and_invalid_files_exit_with_2_and_the_rest_still_runs(capsys, tmp_path, quiet_pcap, settings):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"esto no es una captura")
    code, out, err = run(capsys, [tmp_path / "no-existe.pcap", bad, quiet_pcap], settings)
    assert code == 2
    assert "no-existe.pcap" in err and "bad.pcap" in err
    assert "== quiet.pcap" in out


def test_read_error_wins_over_findings(capsys, tmp_path, scenario_pcap, settings):
    code, _, _ = run(capsys, [scenario_pcap, tmp_path / "no-existe.pcap", "--fail-on", "alta"], settings)
    assert code == 2


def test_wildcards_are_expanded(capsys, tmp_path, scenario_pcap, quiet_pcap, settings):
    folder = tmp_path / "capturas"
    folder.mkdir()
    shutil.copy(scenario_pcap, folder / "a.pcap")
    shutil.copy(quiet_pcap, folder / "b.pcap")
    (folder / "notas.txt").write_text("no es una captura")
    _, out, _ = run(capsys, [folder / "*.pcap", "--json"], settings)
    assert [d["file"]["name"] for d in json.loads(out)] == ["a.pcap", "b.pcap"]


def test_max_packets_marks_the_result_as_partial(capsys, scenario_pcap, settings):
    _, out, _ = run(capsys, [scenario_pcap, "--max-packets", "100"], settings)
    assert "100 paquetes" in out
    assert "métricas son parciales" in out


def test_no_llm_skips_the_model_even_with_a_key(capsys, scenario_pcap):
    # El fixture autouse de conftest hace fallar cualquier llamada real al LLM.
    s = Settings(_env_file=None, llm_api_key="clave-de-prueba")
    code, out, _ = run(capsys, [scenario_pcap, "--no-llm"], s)
    assert code == 0
    assert "Informe (basado en reglas):" in out
    assert "Se pidió --no-llm" in out


def test_control_characters_never_reach_the_terminal(scenario_pcap, settings):
    from app.analysis import analyze_file
    from app.llm_report import generate_report

    result = analyze_file(scenario_pcap)
    evil = "x\x1b]0;titulo\x07\x1b[2J"
    result["dns_findings"][0]["title"] = evil
    result["tls"]["top_sni"][0]["name"] = evil
    result["report"] = generate_report(result, settings, skip_llm_reason="prueba")
    result["report"]["hallazgos"][0]["evidencia"] = evil
    text = cli.format_text(result)
    assert "\x1b" not in text and "\x07" not in text


def test_a_wildcard_always_gives_a_list(capsys, tmp_path, quiet_pcap, settings):
    folder = tmp_path / "una"
    folder.mkdir()
    shutil.copy(quiet_pcap, folder / "solo.pcap")
    _, out, _ = run(capsys, [folder / "*.pcap", "--json"], settings)
    data = json.loads(out)
    assert isinstance(data, list) and len(data) == 1


def test_json_on_screen_is_ascii_only(capsys, scenario_pcap, settings):
    # PowerShell vuelve a codificar lo que se redirige: en ASCII no se rompe ningún acento.
    _, out, _ = run(capsys, [scenario_pcap, "--json"], settings)
    assert out.isascii()
    assert "Ráfaga de consultas DNS" in json.dumps(json.loads(out), ensure_ascii=False)


def test_out_writes_utf8_json(capsys, tmp_path, scenario_pcap, settings):
    target = tmp_path / "resultado.json"
    code, out, err = run(capsys, [scenario_pcap, "--json", "--out", target], settings)
    assert code == 0 and out == ""
    assert "Resultado guardado" in err
    raw = target.read_bytes()
    assert "Ráfaga".encode("utf-8") in raw
    assert json.loads(raw.decode("utf-8"))["capture"]["packets"] == 627


def test_out_writes_utf8_text(capsys, tmp_path, scenario_pcap, quiet_pcap, settings):
    target = tmp_path / "informe.txt"
    _, out, _ = run(capsys, [scenario_pcap, quiet_pcap, "--out", target], settings)
    text = target.read_text(encoding="utf-8")
    assert out == ""
    assert text.count("== ") == 2 and "Conexiones periódicas" in text


def test_out_is_not_written_when_nothing_was_read(capsys, tmp_path, settings):
    target = tmp_path / "vacio.json"
    code, _, _ = run(capsys, [tmp_path / "no-existe.pcap", "--json", "--out", target], settings)
    assert code == 2 and not target.exists()


def test_text_output_with_an_llm_report(scenario_pcap, settings):
    from app.analysis import analyze_file
    from app.example import example_result

    result = analyze_file(scenario_pcap)
    result["report"] = example_result()["report"]  # informe real de Gemini guardado en el repo
    text = cli.format_text(result)
    assert "Informe (LLM · gemini-3.5-flash-lite):" in text
    assert "Próximo paso:" in text and "Limitaciones:" in text
