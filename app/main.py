"""Aplicación FastAPI: vista HTML (Jinja2) y API JSON."""

from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager, nullcontext

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.analysis import MAX_PACKETS, analyze_file
from app.config import PROJECT_ROOT, Settings, get_settings
from app.demo import DemoGuard, DemoRateLimitMiddleware
from app.dns_rules import warm_up as warm_up_dns_rules
from app.example import example_result
from app.export import export_filename, to_markdown
from app.llm_report import generate_report
from app.parser import CaptureFormatError
from app.uploads import BodySizeLimitMiddleware, UploadError, safe_display_name, save_upload

log = logging.getLogger("pcap_analyzer")

APP_DIR = PROJECT_ROOT / "app"
MAX_CHART_PROTOCOLS = 7


# --- Filtros de presentación -------------------------------------------------


def human_bytes(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return f"{n:.1f} TB"


def thousands(n) -> str:
    return f"{int(n or 0):,}".replace(",", ".")


def dec1(x) -> str:
    return f"{float(x or 0):.1f}".replace(".", ",")


def ts(value) -> str:
    """'2026-01-15T12:00:00.000Z' -> '2026-01-15 12:00:00'."""
    return value[:19].replace("T", " ") if value else "-"


def duration(seconds) -> str:
    s = float(seconds or 0)
    if s < 100:
        return f"{s:.1f} s".replace(".", ",")
    minutes, sec = divmod(int(round(s)), 60)
    if minutes < 60:
        return f"{minutes} min {sec} s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min"


def build_chart_data(result: dict) -> dict:
    protos = result["protocols"]
    head, tail = protos[:MAX_CHART_PROTOCOLS], protos[MAX_CHART_PROTOCOLS:]
    labels = [p["protocol"] for p in head]
    packets = [p["packets"] for p in head]
    if tail:
        labels.append("Otros")
        packets.append(sum(p["packets"] for p in tail))
    traffic = result["traffic"]
    bucket = traffic["bucket_seconds"]
    return {
        "protocols": {"labels": labels, "packets": packets},
        "traffic": {
            "labels": [str(p["t"]) for p in traffic["series"]],
            "bytes": [p["bytes"] for p in traffic["series"]],
            "peak_labels": [str((p["second"] // bucket) * bucket) for p in traffic["peaks"][:3]],
        },
    }


def report_context(result: dict) -> dict:
    """Datos de la página del informe, con las versiones descargables ya armadas."""
    name = result["file"]["name"]
    return {
        "r": result,
        "chart_data": build_chart_data(result),
        "export": {
            "markdown": to_markdown(result),
            "markdown_name": export_filename(name, "md"),
            "json_name": export_filename(name, "json"),
        },
    }


# --- Flujo de análisis ---------------------------------------------------------


async def run_analysis(
    settings: Settings, upload: UploadFile, demo: DemoGuard | None = None, use_ai: bool = True
) -> dict:
    """Guarda la subida, la analiza, arma el informe y borra el archivo pase lo que pase."""
    max_packets = settings.demo_max_packets if demo else MAX_PACKETS
    path = None
    try:
        path = await save_upload(upload, settings.max_upload_bytes, settings.upload_dir or None)
        async with demo.analysis_slot if demo else nullcontext():
            result = await run_in_threadpool(analyze_file, path, safe_display_name(upload.filename), max_packets)
        path.unlink(missing_ok=True)  # el informe no necesita el archivo: se borra antes de llamar al LLM
        skip_reason = demo.skip_llm_reason(use_ai) if demo and settings.llm_enabled else None
        result["report"] = await run_in_threadpool(generate_report, result, settings, None, skip_reason)
        return result
    finally:
        await upload.close()
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                log.exception("No se pudo borrar el archivo subido %s", path)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    demo = DemoGuard(settings) if settings.demo_mode else None
    docs = {"docs_url": None, "redoc_url": None, "openapi_url": None} if demo else {}
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # La Public Suffix List tarda unos segundos en cargarse. Se precarga en un hilo
        # aparte para que el primer análisis no los pague y /health responda enseguida.
        threading.Thread(target=warm_up_dns_rules, name="psl-warm-up", daemon=True).start()
        yield

    app = FastAPI(title="PCAP AI Analyzer", version="0.1.0", lifespan=lifespan, **docs)
    app.state.settings = settings
    app.state.demo = demo
    app.add_middleware(BodySizeLimitMiddleware, max_bytes_getter=lambda: app.state.settings.max_upload_bytes)
    if demo:
        app.add_middleware(DemoRateLimitMiddleware, guard=demo)
    app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")

    templates = Jinja2Templates(directory=APP_DIR / "templates")
    templates.env.filters.update(human_bytes=human_bytes, thousands=thousands, duration=duration, ts=ts, dec1=dec1)

    def index_context(error: str | None = None) -> dict:
        s = app.state.settings
        return {
            "error": error,
            "max_mb": s.effective_upload_mb,
            "max_bytes": s.max_upload_bytes,
            "llm_enabled": s.llm_enabled,
            "llm_model": s.llm_model,
            "demo": s.demo_mode,
            "demo_per_hour": s.demo_analyses_per_hour,
        }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse, name="index")
    def index(request: Request):
        return templates.TemplateResponse(request, "index.html", index_context())

    @app.get("/ejemplo", response_class=HTMLResponse, name="example")
    def example(request: Request):
        result = example_result()
        return templates.TemplateResponse(
            request, "report.html", report_context(result)
        )

    # `use_ai` solo se tiene en cuenta en modo demo, donde el visitante elige si su resumen sale hacia el LLM.
    @app.post("/analyze", response_class=HTMLResponse, name="analyze_form")
    async def analyze_form(request: Request, file: UploadFile = File(...), use_ai: bool = Form(False)):
        try:
            result = await run_analysis(settings, file, demo, use_ai)
        except UploadError as exc:
            return templates.TemplateResponse(request, "index.html", index_context(exc.message), status_code=exc.status_code)
        except CaptureFormatError as exc:
            return templates.TemplateResponse(request, "index.html", index_context(str(exc)), status_code=422)
        return templates.TemplateResponse(
            request, "report.html", report_context(result)
        )

    @app.post("/api/analyze")
    async def api_analyze(file: UploadFile = File(...), use_ai: bool = Form(False)):
        try:
            return await run_analysis(settings, file, demo, use_ai)
        except UploadError as exc:
            return JSONResponse({"detail": exc.message}, status_code=exc.status_code)
        except CaptureFormatError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=422)

    return app


app = create_app()
