"""Subida segura de capturas.

Defensas, en orden:

1. `BodySizeLimitMiddleware`: rechaza con 413 cualquier POST a las rutas de
   análisis cuyo `Content-Length` supere el límite, *antes* de que Starlette
   lea el cuerpo. Sin `Content-Length` (transferencia chunked) responde 411.
2. `save_upload`: valida la extensión, copia por bloques contando bytes
   (segundo control de tamaño) y verifica los magic bytes del primer bloque.
3. El llamador borra el archivo en un `finally` (ver `app.main`).
"""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path

from fastapi import UploadFile

from app.parser import detect_format

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}
CHUNK_SIZE = 1024 * 1024
MULTIPART_OVERHEAD = 64 * 1024  # margen para boundaries y cabeceras del multipart
LIMITED_PATHS = {"/analyze", "/api/analyze"}


class UploadError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def safe_display_name(filename: str | None) -> str:
    name = os.path.basename((filename or "").replace("\\", "/")) or "captura"
    return name[:120]


async def save_upload(upload: UploadFile, max_bytes: int, dest_dir: str | None = None) -> Path:
    """Copia la subida a un archivo temporal propio y devuelve su ruta."""
    ext = Path(safe_display_name(upload.filename)).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadError(415, "Solo se aceptan archivos .pcap o .pcapng.")

    fd, tmp_name = tempfile.mkstemp(prefix="pcap-upload-", suffix=ext, dir=dest_dir or None)
    path = Path(tmp_name)
    try:
        total = 0
        header = b""
        with os.fdopen(fd, "wb") as out:
            while chunk := await upload.read(CHUNK_SIZE):
                if len(header) < 4:
                    header += chunk[: 4 - len(header)]
                    if len(header) >= 4 and detect_format(header) is None:
                        raise UploadError(415, "El contenido no es una captura .pcap ni .pcapng (firma inválida).")
                total += len(chunk)
                if total > max_bytes:
                    raise UploadError(413, f"El archivo supera el límite de {max_bytes // (1024 * 1024)} MB.")
                out.write(chunk)
        if total == 0:
            raise UploadError(400, "El archivo está vacío.")
        if len(header) < 4:
            raise UploadError(415, "El archivo es demasiado corto para ser una captura.")
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


class BodySizeLimitMiddleware:
    """Middleware ASGI que corta subidas grandes antes de parsear el multipart."""

    def __init__(self, app, max_bytes_getter) -> None:
        self.app = app
        self.max_bytes_getter = max_bytes_getter

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] not in LIMITED_PATHS:
            await self.app(scope, receive, send)
            return

        max_bytes = self.max_bytes_getter() + MULTIPART_OVERHEAD
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        raw_length = headers.get(b"content-length")
        as_html = scope["path"] == "/analyze"
        if raw_length is None:
            await reject(send, 411, "Falta el encabezado Content-Length.", as_html)
            return
        try:
            length = int(raw_length)
        except ValueError:
            await reject(send, 400, "Content-Length inválido.", as_html)
            return
        if length > max_bytes:
            limit_mb = self.max_bytes_getter() // (1024 * 1024)
            await reject(send, 413, f"El archivo supera el límite de {limit_mb} MB.", as_html)
            return
        await self.app(scope, receive, send)


async def reject(
    send, status: int, message: str, as_html: bool = False, extra_headers: list[tuple[bytes, bytes]] | None = None
) -> None:
    """Respuesta de error mínima para usar desde un middleware ASGI."""
    if as_html:
        body = (
            '<!doctype html><html lang="es"><meta charset="utf-8"><title>Error</title>'
            '<body style="font-family:system-ui;max-width:40rem;margin:3rem auto;padding:0 1rem">'
            f"<h1>No se pudo analizar el archivo</h1><p>{html.escape(message)}</p>"
            '<p><a href="/">Volver</a></p></body></html>'
        ).encode("utf-8")
        content_type = b"text/html; charset=utf-8"
    else:
        body = json.dumps({"detail": message}, ensure_ascii=False).encode("utf-8")
        content_type = b"application/json; charset=utf-8"
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", content_type),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),
                *(extra_headers or []),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
