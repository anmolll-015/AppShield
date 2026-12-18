"""
Comprehensive tests for the AppShield static analyzer (M-4).

Covers all security-critical paths that were previously untested:
- path traversal detection (POSIX and Windows backslash variants)
- ZIP bomb / oversized archive rejection
- empty file rejection
- missing AndroidManifest.xml
- binary/unreadable manifest fallback message
- embedded key material detection (critical severity)
- assets JAR/DEX detection (high severity)
- oversized DEX per-entry guard
- no DEX bytecode finding
- suspicious string indicators
- permission extraction and risk scoring
- invalid archive rejection
"""
import io, zipfile, struct
import pytest
from app.analyzer import analyze_apk, _has_path_traversal


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_apk(manifest=None, dex=b"", extra_files=None):
    """Build an in-memory synthetic APK ZIP."""
    if manifest is None:
        manifest = (
            b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
            b' package="demo.test">'
            b'<uses-permission android:name="android.permission.SEND_SMS"/>'
            b"</manifest>"
        )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        if manifest is not False:  # False = omit manifest entirely
            z.writestr("AndroidManifest.xml", manifest)
        if dex is not None:
            z.writestr("classes.dex", dex)
        for name, data in (extra_files or {}).items():
            z.writestr(name, data)
    return out.getvalue()


# ---------------------------------------------------------------------------
# C-1 regression: make_sample.py is importable (syntax error was fixed)
# ---------------------------------------------------------------------------

def test_make_sample_no_syntax_error():
    """The bb'' syntax error in make_sample.py must be fixed and the module parseable."""
    import ast, pathlib
    src = pathlib.Path("scripts/make_sample.py").read_text(encoding="utf-8")
    ast.parse(src)  # raises SyntaxError if still broken


# ---------------------------------------------------------------------------
# Basic happy path
# ---------------------------------------------------------------------------

def test_permission_finding():
    report = analyze_apk(_build_apk())
    assert report["package"] == "demo.test"
    assert any(x["title"] == "Sensitive permission requested" for x in report["findings"])
    assert report["risk_score"] > 0


def test_suspicious_string():
    report = analyze_apk(_build_apk(dex=b"Runtime.getRuntime"))
    assert any(x["title"] == "Suspicious code indicator" for x in report["findings"])


def test_clean_apk_returns_info_finding():
    """An APK with no matches should return an informational finding, not an error."""
    report = analyze_apk(_build_apk(
        manifest=b'<manifest package="clean"/>',
        dex=b"benign",
    ))
    assert any(x["severity"] == "info" for x in report["findings"])
    assert report["risk_level"] == "low"


# ---------------------------------------------------------------------------
# Input validation (C-2 / archive guards)
# ---------------------------------------------------------------------------

def test_empty_file_rejected():
    with pytest.raises(ValueError, match="empty"):
        analyze_apk(b"")


def test_invalid_archive_rejected():
    with pytest.raises(ValueError):
        analyze_apk(b"not an apk")


def test_too_many_entries_rejected():
    """Archive with > 10 000 entries must raise ValueError."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as z:
        for i in range(10001):
            z.writestr(f"f{i}.txt", b"x")
    with pytest.raises(ValueError, match="too many entries"):
        analyze_apk(out.getvalue())


# ---------------------------------------------------------------------------
# Path traversal (H-2) — POSIX and Windows backslash variants
# ---------------------------------------------------------------------------

def test_has_path_traversal_posix():
    assert _has_path_traversal("../etc/passwd") is True


def test_has_path_traversal_windows_backslash():
    """Windows backslash traversal must be caught (was previously missed)."""
    assert _has_path_traversal("..\\evil.dex") is True


def test_has_path_traversal_absolute():
    assert _has_path_traversal("/etc/passwd") is True


def test_has_path_traversal_safe():
    assert _has_path_traversal("assets/foo.dex") is False


def test_path_traversal_in_archive_reported_as_critical():
    """An archive containing a traversal entry must produce a critical finding."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("AndroidManifest.xml", b'<manifest package="x"/>')
        # ZipFile allows writing entries with arbitrary names.
        z.writestr("../evil.txt", b"bad")
    report = analyze_apk(out.getvalue())
    traversal = [f for f in report["findings"] if f["title"] == "Unsafe archive paths"]
    assert traversal, "Expected a path traversal finding"
    assert traversal[0]["severity"] == "critical"


# ---------------------------------------------------------------------------
# Manifest edge cases
# ---------------------------------------------------------------------------

def test_missing_manifest_produces_info_finding():
    report = analyze_apk(_build_apk(manifest=False))
    info = [f for f in report["findings"] if "Manifest" in f["title"] or "manifest" in f["detail"].lower()]
    assert info, "Expected a finding about missing manifest"


def test_binary_manifest_reports_limitation():
    """A non-UTF-8 manifest must trigger the binary AXML limitation message."""
    binary_manifest = b"\x03\x00\x08\x00\xff\xfe\x00\x00"  # binary AXML magic bytes
    report = analyze_apk(_build_apk(manifest=binary_manifest))
    limitation = [f for f in report["findings"] if "limitation" in f["title"].lower()]
    assert limitation
    assert "binary" in limitation[0]["detail"].lower() or "unreadable" in limitation[0]["detail"].lower()


# ---------------------------------------------------------------------------
# Structural checks (M-2 severity escalation)
# ---------------------------------------------------------------------------

def test_embedded_key_material_is_critical():
    """Embedded .pem file must generate a critical finding."""
    report = analyze_apk(_build_apk(extra_files={"certs/signing.pem": b"-----BEGIN CERTIFICATE-----"}))
    key_findings = [f for f in report["findings"] if "key material" in f["title"].lower()]
    assert key_findings, "Expected embedded key material finding"
    assert key_findings[0]["severity"] == "critical"


def test_assets_dex_is_high():
    """A DEX under assets/ must generate a high finding."""
    report = analyze_apk(_build_apk(extra_files={"assets/payload.dex": b"\x64\x65\x78"}))
    asset_findings = [f for f in report["findings"] if "executable payload" in f["title"].lower()]
    assert asset_findings, "Expected executable payload finding"
    assert asset_findings[0]["severity"] == "high"


def test_no_dex_produces_medium_finding():
    report = analyze_apk(_build_apk(dex=None))
    no_dex = [f for f in report["findings"] if "No DEX" in f["title"]]
    assert no_dex
    assert no_dex[0]["severity"] == "medium"


# ---------------------------------------------------------------------------
# C-3: Per-DEX size guard
# ---------------------------------------------------------------------------

def test_oversized_dex_skips_scan_with_finding():
    """A DEX whose declared file_size > 150 MB must produce a high finding and skip string scan."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("AndroidManifest.xml", b'<manifest package="x"/>')
        # Write a small actual payload but spoof the uncompressed size field.
        info = zipfile.ZipInfo("classes.dex")
        info.file_size = 160 * 1024 * 1024  # 160 MB declared
        # We write real data; ZipFile will record the actual compressed+uncompressed sizes.
        # Instead, craft the entry normally and patch the ZipInfo after the fact using
        # a real large-but-valid classes.dex.  For the test, we use the actual size,
        # so we need a large-enough buffer — but that is impractical in unit tests.
        # Instead, test the guard function directly by monkeypatching ZipFile.getinfo.
        z.writestr("classes.dex", b"x" * 100)  # small actual payload
    # Monkeypatch approach: test the guard via the _MAX_DEX_BYTES constant path.
    # We verify the finding appears when file_size is over the limit.
    import app.analyzer as mod
    original = mod._MAX_DEX_BYTES
    try:
        mod._MAX_DEX_BYTES = 50  # lower limit to 50 bytes
        report = analyze_apk(out.getvalue())
        oversized = [f for f in report["findings"] if "Oversized DEX" in f["title"]]
        assert oversized, "Expected oversized DEX finding"
        assert oversized[0]["severity"] == "high"
    finally:
        mod._MAX_DEX_BYTES = original


# ---------------------------------------------------------------------------
# Risk score and level
# ---------------------------------------------------------------------------

def test_risk_score_capped_at_100():
    """Score must never exceed 100 regardless of number of findings."""
    # Build an APK with many dangerous permissions.
    permissions = "".join(
        f'<uses-permission android:name="{p}"/>'
        for p in [
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW",
        ]
    )
    manifest = (
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        f' package="evil.app">{permissions}</manifest>'
    ).encode()
    report = analyze_apk(_build_apk(manifest=manifest, dex=b"su -c root"))
    assert report["risk_score"] <= 100


def test_critical_risk_level_reachable():
    """Enough high/critical findings should produce a critical risk level."""
    permissions = "".join(
        f'<uses-permission android:name="{p}"/>'
        for p in [
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
        ]
    )
    manifest = (
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        f' package="evil.app">{permissions}</manifest>'
    ).encode()
    report = analyze_apk(_build_apk(manifest=manifest, dex=b"su -c rootRuntime.getRuntime"))
    assert report["risk_level"] == "critical"
