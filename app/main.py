"""FastAPI routes, input limits and static file serving."""
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.llm_analyzer import analyze_condensed_logs
from app.preprocessor import compress_logs

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
SAMPLES_DIR = BASE_DIR / "sample_logs"


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


MAX_LOG_BYTES = _int_env("MAX_LOG_BYTES", 2 * 1024 * 1024)  # 2 MB
TOP_N_DEFAULT = min(max(_int_env("TOP_N_PATTERNS", 15), 1), 50)
RATE_LIMIT_PER_MIN = _int_env("RATE_LIMIT_PER_MIN", 20)

app = FastAPI(title="Incident Log Analyzer", version="1.0.0", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class AnalyzeRequest(BaseModel):
    raw_logs: str = ""
    service_filter: Optional[str] = Field(default=None, max_length=100)
    window_minutes: Optional[int] = Field(default=None, ge=1, le=60 * 24 * 30)
    top_n: int = Field(default=TOP_N_DEFAULT, ge=1, le=50)


# --------------------------- middleware ----------------------------------- #
_hits: Dict[str, Deque[float]] = defaultdict(deque)


@app.middleware("http")
async def guards(request: Request, call_next):
    # 1. reject oversized bodies before they are read into memory
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_LOG_BYTES + 4096:
        return JSONResponse({"detail": "Log payload exceeds the size limit."}, status_code=413)

    # 2. per-IP rate limit on the endpoint that spends LLM quota
    if request.url.path == "/api/analyze" and RATE_LIMIT_PER_MIN > 0:
        ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window = _hits[ip]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= RATE_LIMIT_PER_MIN:
            return JSONResponse({"detail": "Too many requests. Try again in a minute."}, status_code=429)
        window.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"
    )
    return response


# ----------------------------- routes ------------------------------------- #
@app.get("/")
def serve_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health_check():
    return {"status": "ok", "llm_configured": bool(os.getenv("GEMINI_API_KEY", "").strip())}


def _sample_files() -> Dict[str, Path]:
    return {p.stem: p for p in sorted(SAMPLES_DIR.glob("*.log"))} if SAMPLES_DIR.exists() else {}


@app.get("/api/samples")
def list_samples():
    return {"samples": list(_sample_files())}


@app.get("/api/samples/{name}")
def get_sample(name: str):
    path = _sample_files().get(name)  # lookup by whitelist, never build a path from user input
    if path is None:
        raise HTTPException(status_code=404, detail="Unknown sample.")
    return {"name": name, "logs": path.read_text(encoding="utf-8")}


@app.post("/api/analyze")
def analyze_logs(payload: AnalyzeRequest):
    if not payload.raw_logs.strip():
        raise HTTPException(status_code=400, detail="Paste or upload some logs first.")
    if len(payload.raw_logs.encode("utf-8")) > MAX_LOG_BYTES:
        raise HTTPException(status_code=413, detail="Log payload exceeds the size limit.")
    try:
        compressed = compress_logs(
            raw_logs=payload.raw_logs,
            service_filter=payload.service_filter,
            window_minutes=payload.window_minutes,
            top_n=payload.top_n,
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

    analysis = analyze_condensed_logs(compressed["condensed_prompt_text"], compressed["patterns"])
    return {
        "analysis": analysis,
        "metrics": compressed["metrics"],
        "patterns": compressed["patterns"],
        "condensed_prompt_text": compressed["condensed_prompt_text"],
    }
