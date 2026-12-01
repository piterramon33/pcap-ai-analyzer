"""Aplicación FastAPI."""

from __future__ import annotations

import logging

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app.analysis import analyze_file
from app.config import Settings, get_settings
from app.llm_report import generate_report
from app.parser import CaptureFormatError
from app.uploads import BodySizeLimitMiddleware, UploadError, safe_display_name, save_upload

log = logging.getLogger("pcap_analyzer")


async def run_analysis(settings: Settings, upload: UploadFile) -> dict:
    """Guarda la subida, la analiza, arma el informe y borra el archivo pase lo que pase."""
    path = None
    try:
        path = await save_upload(upload, settings.max_upload_bytes, settings.upload_dir or None)
        result = await run_in_threadpool(analyze_file, path, safe_display_name(upload.filename))
        path.unlink(missing_ok=True)  # el informe no necesita el archivo: se borra antes de llamar al LLM
        result["report"] = await run_in_threadpool(generate_report, result, settings)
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
    app = FastAPI(title="PCAP AI Analyzer", version="0.1.0")
    app.state.settings = settings
    app.add_middleware(BodySizeLimitMiddleware, max_bytes_getter=lambda: app.state.settings.max_upload_bytes)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/analyze")
    async def api_analyze(request: Request, file: UploadFile = File(...)):
        try:
            return await run_analysis(request.app.state.settings, file)
        except UploadError as exc:
            return JSONResponse({"detail": exc.message}, status_code=exc.status_code)
        except CaptureFormatError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=422)

    return app


app = create_app()
