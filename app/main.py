"""Aplicación FastAPI."""

from fastapi import FastAPI

app = FastAPI(title="PCAP AI Analyzer")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
