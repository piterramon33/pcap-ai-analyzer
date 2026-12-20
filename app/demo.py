"""Límites para publicar la app como demo abierta (`DEMO_MODE=true`).

Protegen dos cosas: la clave del LLM y los recursos del servidor.

* `DailyBudget`: tope global de informes con IA por día (UTC). Al agotarse se
  usa el informe por reglas.
* `RateLimiter`: análisis por hora y por IP. Es una segunda capa: frena a un
  visitante insistente, no a alguien con muchas IP.
* Un solo análisis a la vez (`analysis_slot`).

Los contadores viven en memoria: se reinician si el proceso se reinicia y solo
valen con un único worker. Por eso la defensa de fondo es usar para la demo una
clave propia, con cuota limitada en el panel del proveedor.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import threading
import time
from collections import deque
from collections.abc import Callable

from app.config import Settings
from app.uploads import LIMITED_PATHS, reject

log = logging.getLogger("pcap_analyzer")

WINDOW_SECONDS = 3600
MAX_TRACKED_CLIENTS = 10_000
SECONDS_PER_DAY = 86_400


class DailyBudget:
    """Tope de usos por día UTC."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.time) -> None:
        self.limit = limit
        self._clock = clock
        self._day = -1
        self._used = 0
        self._lock = threading.Lock()

    def try_spend(self) -> bool:
        with self._lock:
            day = int(self._clock() // SECONDS_PER_DAY)
            if day != self._day:
                self._day, self._used = day, 0
            if self._used >= self.limit:
                return False
            self._used += 1
            return True


class RateLimiter:
    """Ventana deslizante de una hora por cliente."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}

    def retry_after(self, key: str) -> int:
        """Registra el intento. Devuelve 0 si se permite o los segundos a esperar."""
        now = self._clock()
        hits = self._hits.get(key)
        if hits is None:
            if len(self._hits) >= MAX_TRACKED_CLIENTS:
                self._prune(now)
            hits = self._hits[key] = deque()
        while hits and now - hits[0] >= WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= self.limit:
            oldest = hits[0] if hits else now
            return max(1, math.ceil(WINDOW_SECONDS - (now - oldest)))
        hits.append(now)
        return 0

    def _prune(self, now: float) -> None:
        self._hits = {k: h for k, h in self._hits.items() if h and now - h[-1] < WINDOW_SECONDS}
        while len(self._hits) >= MAX_TRACKED_CLIENTS:  # sigue lleno: se descarta el más antiguo
            self._hits.pop(next(iter(self._hits)))


def forwarded_hops(scope: dict) -> list[str]:
    raw = b",".join(v for k, v in scope.get("headers", []) if k.lower() == b"x-forwarded-for")
    return [part.strip() for part in raw.decode("latin-1").split(",") if part.strip()]


def client_key(scope: dict, trusted_hops: int) -> str:
    """Identifica al cliente para el límite por IP.

    `X-Forwarded-For` lo puede inventar el cliente, pero cada proxy agrega al
    final la IP que vio. Con N proxies de confianza, la entrada N contando desde
    la derecha es la primera que el cliente no controla. Con 0 se ignora el
    encabezado y se usa la IP de la conexión.
    """
    address = (scope.get("client") or ("desconocido", 0))[0]
    if trusted_hops > 0:
        hops = forwarded_hops(scope)
        if len(hops) >= trusted_hops:
            address = hops[-trusted_hops]
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address[:64]
    if ip.version == 6:  # un usuario suele controlar un /64 entero
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


class DemoGuard:
    """Estado de los límites de la demo."""

    def __init__(self, settings: Settings) -> None:
        self.llm_budget = DailyBudget(settings.demo_daily_llm_reports)
        self.rate_limiter = RateLimiter(settings.demo_analyses_per_hour)
        self.trusted_hops = settings.demo_trusted_proxy_hops
        self.analysis_slot = asyncio.Semaphore(1)

    def skip_llm_reason(self, wants_ai: bool) -> str | None:
        """Motivo para no llamar al LLM, o None si se puede (y descuenta un uso)."""
        if not wants_ai:
            return "Elegiste no usar IA: el informe se armó con reglas fijas y no se envió nada a un modelo."
        if not self.llm_budget.try_spend():
            return "La demo llegó al tope diario de informes con IA: se muestra el informe basado en reglas."
        return None


class DemoRateLimitMiddleware:
    """Responde 429 antes de leer el cuerpo de la subida."""

    def __init__(self, app, guard: DemoGuard) -> None:
        self.app = app
        self.guard = guard
        self._hops_logged = False

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] == "POST" and scope["path"] in LIMITED_PATHS:
            if not self._hops_logged:  # para calibrar DEMO_TRUSTED_PROXY_HOPS; solo la cantidad, nunca las IP
                self._hops_logged = True
                log.warning(
                    "X-Forwarded-For trae %d entradas; DEMO_TRUSTED_PROXY_HOPS=%d",
                    len(forwarded_hops(scope)),
                    self.guard.trusted_hops,
                )
            wait = self.guard.rate_limiter.retry_after(client_key(scope, self.guard.trusted_hops))
            if wait:
                minutes = math.ceil(wait / 60)
                await reject(
                    send,
                    429,
                    f"Llegaste al límite de análisis por hora de la demo. Probá de nuevo en {minutes} min.",
                    as_html=scope["path"] == "/analyze",
                    extra_headers=[(b"retry-after", str(wait).encode())],
                )
                return
        await self.app(scope, receive, send)
