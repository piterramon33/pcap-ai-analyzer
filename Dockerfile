FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv
COPY pyproject.toml README.md LICENSE ./
COPY app ./app
COPY scripts ./scripts
RUN pip install -e . \
    && useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000
# Un solo worker: los límites del modo demo viven en la memoria del proceso.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
