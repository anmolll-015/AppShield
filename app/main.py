"""AppShield local web application and JSON API."""
from fastapi import FastAPI, File, Request, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from app.config import MAX_UPLOAD_MB
from app.analyzer import analyze_apk

BASE = Path(__file__).resolve().parent.parent

# Rate limiter: keyed by client IP.
limiter = Limiter(key_func=get_remote_address, default_limits=["30/minute"])

app = FastAPI(title="AppShield", version="1.0.0", description="Safe static APK triage demo")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# H-1: Restrict cross-origin requests to same-origin only.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# H-1 / H-3: Inject security headers on every response.
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    ),
    "Cache-Control": "no-store",
}


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    """Attach security headers to every HTTP response."""
    response = await call_next(request)
    for header, value in _SECURITY_HEADERS.items():
        response.headers[header] = value
    return response


app.mount("/static", StaticFiles(directory=BASE / "web"), name="static")


@app.get("/", response_class=HTMLResponse)
def home():
    return (BASE / "web" / "index.html").read_text(encoding="utf-8")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "appshield"}


@app.post("/api/scan")
@limiter.limit("10/minute")  # max 10 scans per IP per minute on public deployment
async def scan(request: Request, file: UploadFile = File(...)):
    name = file.filename or "upload.apk"
    if not name.lower().endswith(".apk"):
        raise HTTPException(400, "Please upload a file with the .apk extension.")

    # C-2: Use an exact byte cap.
    limit = MAX_UPLOAD_MB * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"Upload exceeds {MAX_UPLOAD_MB} MB limit.")

    try:
        return analyze_apk(data, name)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
