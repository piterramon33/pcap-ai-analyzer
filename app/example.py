"""Análisis de ejemplo: la captura sintética del proyecto, sin gastar la clave del LLM.

La captura se genera y se analiza de verdad la primera vez y el resultado queda
en memoria. El informe es uno real que escribió el modelo para esta misma
captura, guardado en `example_report.json`: como la captura es determinística,
no hace falta volver a pedirlo.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
from functools import lru_cache
from pathlib import Path

from app.analysis import analyze_file
from app.config import PROJECT_ROOT

GENERATOR = PROJECT_ROOT / "scripts" / "generate_synthetic_pcap.py"
REPORT = Path(__file__).with_name("example_report.json")
DISPLAY_NAME = "ejemplo-sintetico.pcap"


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_synthetic_pcap", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@lru_cache(maxsize=1)
def example_result() -> dict:
    with tempfile.TemporaryDirectory(prefix="pcap-example-") as tmp:
        path = Path(tmp) / DISPLAY_NAME
        _load_generator().write_capture(path)
        result = analyze_file(path, DISPLAY_NAME)
    result["report"] = json.loads(REPORT.read_text(encoding="utf-8"))
    result["example"] = True
    return result
