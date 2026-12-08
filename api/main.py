"""FastAPI application entry point.

Runtime configuration (environment variables):

    STORAGE_PATH              SQLite database path (default: data/fw-insight.db)
    MAX_RULES                 Reject configs with more security rules (default: 5000)
    MAX_UPLOAD_MB             Reject larger uploads (default: 50)
    FW_INSIGHT_STATIC_DIR     Built web UI to serve (default: ./static, then ./web/dist)
    FW_INSIGHT_AUTH_USER      \
    FW_INSIGHT_AUTH_PASSWORD  / Require HTTP Basic auth for everything but /health
    FW_INSIGHT_CORS_ORIGINS   Comma-separated origins allowed cross-origin (default: none)
"""

import base64
import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

from api.routes import analysis, diff, export, sessions, upload
from api.storage import init_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

VERSION = "0.1.0"
_REPO_ROOT = Path(__file__).resolve().parent.parent


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="fw-insight",
    description="Firewall configuration visualization and analysis platform",
    version=VERSION,
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1024)

_cors_origins = [
    o.strip() for o in os.environ.get("FW_INSIGHT_CORS_ORIGINS", "").split(",") if o.strip()
]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


# --- Optional HTTP Basic auth -------------------------------------------------
# Firewall configs are sensitive. When the server is reachable by anyone else,
# set FW_INSIGHT_AUTH_USER / FW_INSIGHT_AUTH_PASSWORD. Browsers prompt natively,
# so the web UI needs no changes.
_AUTH_USER = os.environ.get("FW_INSIGHT_AUTH_USER", "")
_AUTH_PASSWORD = os.environ.get("FW_INSIGHT_AUTH_PASSWORD", "")


def _authorized(header: str | None) -> bool:
    if not header or not header.lower().startswith("basic "):
        return False
    try:
        user, _, password = base64.b64decode(header[6:]).decode("utf-8").partition(":")
    except (ValueError, UnicodeDecodeError):
        return False
    return secrets.compare_digest(user, _AUTH_USER) & secrets.compare_digest(
        password, _AUTH_PASSWORD
    )


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if _AUTH_USER and _AUTH_PASSWORD and request.url.path != "/health":
        if not _authorized(request.headers.get("authorization")):
            return Response(
                status_code=401,
                content="Authentication required",
                headers={"WWW-Authenticate": 'Basic realm="fw-insight"'},
            )
    return await call_next(request)


if not (_AUTH_USER and _AUTH_PASSWORD):
    logger.info("Authentication disabled (set FW_INSIGHT_AUTH_USER/PASSWORD to enable)")


# --- API ----------------------------------------------------------------------
@app.get("/health")
def health_check():
    return {"status": "ok", "version": VERSION}


@app.get("/api/v1/parsers")
def list_parsers():
    from parsers import list_parsers

    return {"parsers": list_parsers()}


app.include_router(upload.router, prefix="/api/v1", tags=["upload"])
app.include_router(sessions.router, prefix="/api/v1", tags=["sessions"])
app.include_router(analysis.router, prefix="/api/v1", tags=["analysis"])
app.include_router(diff.router, prefix="/api/v1", tags=["diff"])
app.include_router(export.router, prefix="/api/v1", tags=["export"])


# --- Web UI -------------------------------------------------------------------
def _find_static_dir() -> Path | None:
    configured = os.environ.get("FW_INSIGHT_STATIC_DIR")
    candidates = (
        [Path(configured)] if configured else [_REPO_ROOT / "static", _REPO_ROOT / "web" / "dist"]
    )
    for c in candidates:
        if (c / "index.html").is_file():
            return c.resolve()
    return None


static_dir = _find_static_dir()
if static_dir:
    logger.info("Serving web UI from %s", static_dir)
else:
    logger.warning("Web UI not built; API only. Run 'npm run build' in web/.")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    """Serve built assets, falling back to index.html for client-side routes."""
    if path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")
    if static_dir is None:
        return JSONResponse(
            {"detail": "Web UI not built. Run 'npm run build' in web/, or use the API."},
            status_code=404,
        )
    candidate = (static_dir / path).resolve()
    if path and candidate.is_file() and candidate.is_relative_to(static_dir):
        return FileResponse(candidate)
    return FileResponse(static_dir / "index.html")
