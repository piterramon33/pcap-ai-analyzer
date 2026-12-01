import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import generate_synthetic_pcap as synth  # noqa: E402


@pytest.fixture(scope="session")
def synth_module():
    return synth


@pytest.fixture(scope="session")
def scenario_pcap(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("captures") / "scenario.pcap"
    synth.write_capture(path, "pcap")
    return path


@pytest.fixture(scope="session")
def scenario_pcapng(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("captures") / "scenario.pcapng"
    synth.write_capture(path, "pcapng")
    return path
