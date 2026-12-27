"""Compara estrategias de lectura sobre una captura sintética grande.

Uso (PowerShell):
    python scripts/benchmark_parser.py --mb 50

Mide, sobre el mismo archivo:
  1. el pipeline del proyecto (RawPcapReader + struct + Scapy solo para DNS),
  2. Scapy PcapReader con disección completa de cada paquete (streaming),
  3. Scapy rdpcap (carga todo en memoria),
  4. pyshark, solo con --with-pyshark y si tshark está instalado.
     Es muy lento (decenas de paquetes por segundo): usarlo con --mb 5.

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
from app.dns_rules import warm_up as warm_up_dns_rules  # noqa: E402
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
    parser.add_argument(
        "--with-pyshark",
        action="store_true",
        help="comparar pyshark contra el pipeline del proyecto (sin las variantes de Scapy); es muy lento: usar con --mb 5",
    )
    parser.add_argument("--keep", help="guardar la captura generada en esta ruta")
    args = parser.parse_args()

    tmpdir = Path(tempfile.mkdtemp(prefix="pcap-bench-"))
    path = Path(args.keep) if args.keep else tmpdir / "bench.pcap"
    write_capture(path, "pcap", target_mb=args.mb, filler=args.filler)
    size_mb = path.stat().st_size / (1024 * 1024)

    candidates = [("Pipeline del proyecto (RawPcapReader + struct)", project_pipeline)]
    if not args.only_project and not args.with_pyshark:
        candidates += [
            ("Scapy PcapReader, disección completa", scapy_streaming),
            ("Scapy rdpcap (todo en memoria)", scapy_rdpcap),
        ]
    try:
        import pyshark  # type: ignore[import-not-found]  # noqa: F401
        from pyshark.tshark.tshark import TSharkNotFoundException, get_process_path, get_tshark_version

        has_pyshark = True
    except ImportError:
        has_pyshark = False
    has_tshark = False
    if has_pyshark:
        try:  # la misma búsqueda que usa pyshark: PATH y la carpeta de instalación de Wireshark
            tshark_path = get_process_path()
            has_tshark = True
            print(f"tshark {get_tshark_version(tshark_path)} en {tshark_path}")
        except TSharkNotFoundException:
            pass
    if args.with_pyshark and has_tshark and has_pyshark:
        candidates.append(("pyshark FileCapture, modo por defecto (tshark)", pyshark_reader))

    print(f"Archivo: {size_mb:.1f} MB, relleno '{args.filler}' · Python {platform.python_version()} · Scapy {scapy.VERSION} · {platform.system()} {platform.release()} · {platform.processor() or platform.machine()}")
    # La Public Suffix List se carga una sola vez por proceso (la app la precarga al arrancar).
    # Se carga antes de medir para que su costo fijo no se confunda con el de leer paquetes.
    t0 = time.perf_counter()
    warm_up_dns_rules()
    print(f"Carga única de la Public Suffix List, fuera de los tiempos: {time.perf_counter() - t0:.1f} s")
    print()
    print("| Estrategia | Paquetes | Tiempo (s) | Paquetes/s | Pico de memoria Python (MB) |")
    print("|---|---:|---:|---:|---:|")
    try:
        for name, fn in candidates:
            seconds, n = timed(fn, path)
            if fn is pyshark_reader:
                # tracemalloc solo ve la memoria de Python, no la del proceso tshark,
                # y una segunda pasada de pyshark tarda tanto como la primera.
                mem_text = "n/d (tshark aparte)"
            else:
                mem_text = f"{peak_mb(fn, path):.0f}"
            print(f"| {name} | {n:,} | {seconds:.1f} | {n / seconds:,.0f} | {mem_text} |", flush=True)
        if args.with_pyshark and not (has_tshark and has_pyshark):
            print("| pyshark (tshark) | no medido: requiere tshark/Wireshark instalado | | | |")
    finally:
        if not args.keep:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
