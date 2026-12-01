import asyncio
import io

import pytest
from fastapi import UploadFile
from fastapi.testclient import TestClient

import app.main as main_module
from app.config import Settings
from app.main import create_app
from app.uploads import UploadError, save_upload


@pytest.fixture
def upload_dir(tmp_path):
    d = tmp_path / "uploads"
    d.mkdir()
    return d


@pytest.fixture
def client(upload_dir):
    settings = Settings(_env_file=None, upload_dir=str(upload_dir), max_upload_mb=1, llm_api_key="")
    return TestClient(create_app(settings), raise_server_exceptions=False)


def post(client, name, data, path="/api/analyze"):
    return client.post(path, files={"file": (name, data, "application/octet-stream")})


def test_analyze_pcap_and_cleanup(client, upload_dir, scenario_pcap):
    r = post(client, "scenario.pcap", scenario_pcap.read_bytes())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["capture"]["packets"] == 486
    assert body["file"] == {"name": "scenario.pcap", "size_bytes": scenario_pcap.stat().st_size, "format": "pcap"}
    assert {f["rule"] for f in body["dns_findings"]} == {"long_domain", "nxdomain_rate", "query_burst"}
    assert list(upload_dir.iterdir()) == []  # el archivo se borró


def test_analyze_pcapng(client, upload_dir, scenario_pcapng):
    r = post(client, "scenario.pcapng", scenario_pcapng.read_bytes())
    assert r.status_code == 200
    assert r.json()["file"]["format"] == "pcapng"
    assert list(upload_dir.iterdir()) == []


def test_rejects_wrong_extension(client, upload_dir, scenario_pcap):
    r = post(client, "scenario.txt", scenario_pcap.read_bytes())
    assert r.status_code == 415
    assert list(upload_dir.iterdir()) == []


def test_rejects_wrong_magic(client, upload_dir):
    r = post(client, "fake.pcap", b"MZ" + b"\x00" * 500)
    assert r.status_code == 415
    assert "firma" in r.json()["detail"]
    assert list(upload_dir.iterdir()) == []


def test_rejects_empty_file(client, upload_dir):
    r = post(client, "empty.pcap", b"")
    assert r.status_code == 400
    assert list(upload_dir.iterdir()) == []


def test_rejects_oversized_body_before_parsing(client, upload_dir):
    big = b"\xd4\xc3\xb2\xa1" + b"\x00" * (2 * 1024 * 1024)
    r = post(client, "big.pcap", big)
    assert r.status_code == 413
    assert "1 MB" in r.json()["detail"]
    assert list(upload_dir.iterdir()) == []


def test_rejects_chunked_body_without_length(client):
    r = client.post(
        "/api/analyze",
        content=iter([b"--x\r\n", b"data"]),
        headers={"content-type": "multipart/form-data; boundary=x"},
    )
    assert r.status_code == 411


def test_save_upload_counts_bytes_itself(tmp_path):
    """Segundo control de tamaño, por si el middleware no estuviera."""
    data = b"\xd4\xc3\xb2\xa1" + b"\x00" * 5000
    upload = UploadFile(file=io.BytesIO(data), filename="x.pcap")
    with pytest.raises(UploadError) as err:
        asyncio.run(save_upload(upload, max_bytes=1000, dest_dir=str(tmp_path)))
    assert err.value.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_corrupt_capture_returns_422_and_cleans_up(client, upload_dir):
    corrupt = b"\x0a\x0d\x0d\x0a" + b"\xff" * 300  # firma pcapng y basura
    r = post(client, "corrupt.pcapng", corrupt)
    assert r.status_code == 422
    assert list(upload_dir.iterdir()) == []


def test_file_is_deleted_even_if_analysis_crashes(client, upload_dir, scenario_pcap, monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("fallo inesperado")

    monkeypatch.setattr(main_module, "analyze_file", boom)
    r = post(client, "scenario.pcap", scenario_pcap.read_bytes())
    assert r.status_code == 500
    assert list(upload_dir.iterdir()) == []


def test_display_name_strips_paths(client, scenario_pcap):
    r = post(client, "..\\..\\secret\\evil.pcap", scenario_pcap.read_bytes())
    assert r.json()["file"]["name"] == "evil.pcap"
