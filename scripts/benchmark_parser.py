"""Compara estrategias de lectura sobre una captura sintética grande.

Uso (PowerShell):
    python scripts/benchmark_parser.py --mb 50

Mide, sobre el mismo archivo:
  1. el pipeline del proyecto (RawPcapReader + struct + Scapy solo para DNS),
  2. Scapy PcapReader con disección completa de cada paquete (streaming),
  3. Scapy rdpcap (carga todo en memoria),
  4. pyshark, solo si tshark está instalado.

El tiempo y la memoria se miden en pasadas distintas: tracemalloc
ralentiza la ejecución y distorsionaría los tiempos.
"""

from __future__ import annotations

import argparse
import gc
import logging
import platform
import shutil
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

logging.getLogger("scapy").setLevel(logging.ERROR)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import scapy  # noqa: E402
from scapy.all import PcapReader, rdpcap  # noqa: E402  (carga todas las capas, como haría un usuario de Scapy)

from app.analysis import analyze_file  # noqa: E402
from generate_synthetic_pcap import write_capture  # noqa: E402


def project_pipeline(path: Path) -> int:
    return analyze_file(path)["capture"]["packets"]


def scapy_streaming(path: Path) -> int:
    # Solo diseca: no llama a len(pkt), que en Scapy reconstruye los bytes del paquete.
    n = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            n += 1
            _ = pkt.time
    return n


def scapy_rdpcap(path: Path) -> int:
    return len(rdpcap(str(path)))


def pyshark_reader(path: Path) -> int:
    import pyshark  # type: ignore[import-not-found]

    cap = pyshark.FileCapture(str(path), keep_packets=False)
    n = sum(1 for _ in cap)
    cap.close()
    return n


def timed(fn, path: Path) -> tuple[float, int]:
    gc.collect()
    t0 = time.perf_counter()
    n = fn(path)
    return time.perf_counter() - t0, n


def peak_mb(fn, path: Path) -> float:
    gc.collect()
    tracemalloc.start()
    fn(path)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / (1024 * 1024)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mb", type=float, default=50.0)
    parser.add_argument(
        "--filler",
        choices=["mixed", "dns"],
        default="mixed",
        help="mixed = TCP/UDP variado; dns = casi todo DNS (captura de un resolver)",
    )
    parser.add_argument("--only-project", action="store_true", help="medir solo el pipeline del proyecto")
    parser.add_argument("--keep", help="guardar la captura generada en esta ruta")
    args = parser.parse_args()

    tmpdir = Path(tempfile.mkdtemp(prefix="pcap-bench-"))
    path = Path(args.keep) if args.keep else tmpdir / "bench.pcap"
    write_capture(path, "pcap", target_mb=args.mb, filler=args.filler)
    size_mb = path.stat().st_size / (1024 * 1024)

    candidates = [("Pipeline del proyecto (RawPcapReader + struct)", project_pipeline)]
    if not args.only_project:
        candidates += [
            ("Scapy PcapReader, disección completa", scapy_streaming),
            ("Scapy rdpcap (todo en memoria)", scapy_rdpcap),
        ]
    has_tshark = shutil.which("tshark") is not None
    try:
        import pyshark  # type: ignore[import-not-found]  # noqa: F401

        has_pyshark = True
    except ImportError:
        has_pyshark = False
    if has_tshark and has_pyshark and not args.only_project:
        candidates.append(("pyshark (tshark)", pyshark_reader))

    print(f"Archivo: {size_mb:.1f} MB, relleno '{args.filler}' · Python {platform.python_version()} · Scapy {scapy.VERSION} · {platform.system()} {platform.release()} · {platform.processor() or platform.machine()}")
    print()
    print("| Estrategia | Paquetes | Tiempo (s) | Paquetes/s | Pico de memoria Python (MB) |")
    print("|---|---:|---:|---:|---:|")
    try:
        for name, fn in candidates:
            seconds, n = timed(fn, path)
            mem = peak_mb(fn, path)
            print(f"| {name} | {n:,} | {seconds:.1f} | {n / seconds:,.0f} | {mem:.0f} |")
        if not (has_tshark and has_pyshark) and not args.only_project:
            print("| pyshark (tshark) | no medido: requiere tshark/Wireshark instalado | | | |")
    finally:
        if not args.keep:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
