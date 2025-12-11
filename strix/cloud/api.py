"""Strix Cloud SaaS Backend API."""

from fastapi import FastAPI, status
from fastapi.responses import JSONResponse

from strix.cloud.db import init_db


app = FastAPI(
    title="Strix Cloud",
    description="SaaS backend for Strix penetration testing platform",
    version="0.1.0",
)


@app.on_event("startup")
async def startup_event() -> None:
    """Initialize database on startup."""
    try:
        await init_db()
    except OSError as e:
        print(f"Failed to initialize database: {e}")  # noqa: T201


@app.get("/health", status_code=status.HTTP_200_OK)
async def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/ready", response_model=None)
async def ready() -> dict[str, str] | JSONResponse:
    """Readiness check endpoint."""
    try:
        return {"status": "ready"}
    except OSError as e:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "not_ready", "error": str(e)},
        )


@app.get("/", status_code=status.HTTP_200_OK)
async def root() -> dict[str, str]:
    """Root endpoint."""
    return {
        "message": "Strix Cloud API",
        "version": "0.1.0",
    }
