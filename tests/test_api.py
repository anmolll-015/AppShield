"""API-level integration tests (M-4)."""
import io, zipfile
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def _synthetic_apk(package="demo"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", f'<manifest package="{package}"/>'.encode())
        z.writestr("classes.dex", b"benign")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


# ---------------------------------------------------------------------------
# Security headers (H-1)
# ---------------------------------------------------------------------------

def test_security_headers_present():
    r = client.get("/api/health")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert "content-security-policy" in r.headers
    assert "frame-ancestors" in r.headers["content-security-policy"]


# ---------------------------------------------------------------------------
# File type validation
# ---------------------------------------------------------------------------

def test_reject_non_apk():
    r = client.post("/api/scan", files={"file": ("bad.txt", b"x")})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# Full scan pipeline
# ---------------------------------------------------------------------------

def test_scan_synthetic_apk():
    r = client.post("/api/scan", files={"file": ("demo.apk", _synthetic_apk())})
    assert r.status_code == 200
    body = r.json()
    assert "risk_score" in body
    assert "findings" in body
    assert "sha256" in body
    assert len(body["sha256"]) == 64


def test_scan_returns_correct_package_name():
    r = client.post("/api/scan", files={"file": ("test.apk", _synthetic_apk("org.example"))})
    assert r.status_code == 200
    # Package 'org.example' has no dangerous permissions so risk_score may be 0
    assert r.json()["package"] == "org.example"


def test_scan_empty_body_returns_400():
    """Sending a zero-byte file must return 400."""
    r = client.post("/api/scan", files={"file": ("empty.apk", b"")})
    assert r.status_code == 400
