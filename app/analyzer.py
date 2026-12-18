"""Static APK triage engine. It never installs or executes uploaded APK files."""
from __future__ import annotations
import hashlib, io, re, zipfile
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# Maximum uncompressed size for a single DEX entry (C-3: per-entry guard).
_MAX_DEX_BYTES = 150 * 1024 * 1024  # 150 MB

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": ("high", "Read SMS messages"),
    "android.permission.RECEIVE_SMS": ("high", "Receive SMS messages"),
    "android.permission.SEND_SMS": ("high", "Send SMS messages"),
    "android.permission.READ_CALL_LOG": ("high", "Read call history"),
    "android.permission.WRITE_CALL_LOG": ("high", "Modify call history"),
    "android.permission.RECORD_AUDIO": ("medium", "Record audio"),
    "android.permission.CAMERA": ("medium", "Use the camera"),
    "android.permission.READ_CONTACTS": ("medium", "Read contacts"),
    "android.permission.ACCESS_FINE_LOCATION": ("medium", "Access precise location"),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("high", "Access location in background"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "Display overlays over other apps"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "Request installation of other packages"),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", "Enumerate installed applications"),
    "android.permission.READ_PHONE_STATE": ("medium", "Read phone state or identifiers"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("high", "Accessibility service capability"),
}
SUSPICIOUS_STRINGS = {
    b"Runtime.getRuntime": ("high", "Runtime command execution reference"),
    b"su -c": ("high", "Root command reference"),
    b" DexClassLoader": ("medium", "Dynamic code loading reference"),
    b"HttpURLConnection": ("low", "Network connection reference"),
    b"AccessibilityService": ("medium", "Accessibility service reference"),
    b"android.permission.SEND_SMS": ("high", "SMS sending permission string"),
}
RISK_POINTS = {"critical": 35, "high": 18, "medium": 8, "low": 3, "info": 0}


def _finding(severity, title, detail, evidence=""):
    return {"severity": severity, "title": title, "detail": detail, "evidence": evidence}


def _parse_manifest(data: bytes):
    """Parse readable XML manifests; binary AXML is reported as unavailable, not guessed."""
    try:
        text = data.decode("utf-8")
        root = ET.fromstring(text)
    except (UnicodeDecodeError, ET.ParseError, ValueError):
        return None, [], "Binary or unreadable AndroidManifest.xml; permission extraction unavailable in this lightweight build."
    package = root.attrib.get("package", "unknown")
    permissions = []
    for node in root.iter():
        if node.tag.endswith("uses-permission") or node.tag.endswith("uses-permission-sdk-23"):
            name = node.attrib.get(ANDROID_NS + "name") or node.attrib.get("name")
            if name:
                permissions.append(name)
    return package, sorted(set(permissions)), ""


def _has_path_traversal(name: str) -> bool:
    """Return True if a ZIP entry name contains path traversal sequences.

    H-2: Normalize both POSIX '/' and Windows '\\' separators before checking,
    so that entries like '..\\evil' are caught regardless of which separator
    the archive author used.
    """
    # Normalise Windows backslashes to forward slashes first.
    normalised = name.replace("\\", "/")
    path = PurePosixPath(normalised)
    if path.is_absolute():
        return True
    # Check every component for a bare '..' traversal segment.
    return ".." in path.parts


def analyze_apk(raw: bytes, filename: str = "upload.apk"):
    if not raw:
        raise ValueError("The uploaded file is empty.")
    if not zipfile.is_zipfile(io.BytesIO(raw)):
        raise ValueError("The file is not a valid APK/ZIP archive.")
    findings, permissions = [], []
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            infos = zf.infolist()
            if len(infos) > 10000:
                raise ValueError("Archive contains too many entries.")
            total_uncompressed = sum(i.file_size for i in infos)
            if total_uncompressed > 500 * 1024 * 1024:
                raise ValueError("Uncompressed archive size exceeds the 500 MB safety limit.")
            names = [i.filename for i in infos]

            # H-2: Use normalised path traversal check that handles backslashes.
            if any(_has_path_traversal(n) for n in names):
                # M-2: Path traversal is an immediately critical structural issue.
                findings.append(_finding("critical", "Unsafe archive paths", "Archive contains path traversal-like entry names."))

            manifest = None
            for info in infos:
                if info.filename == "AndroidManifest.xml":
                    if info.file_size > 5 * 1024 * 1024:
                        raise ValueError("AndroidManifest.xml is unexpectedly large.")
                    manifest = zf.read(info)
                    break
            package, permissions, manifest_note = (None, [], "AndroidManifest.xml is missing.")
            if manifest is not None:
                package, permissions, manifest_note = _parse_manifest(manifest)
            if manifest_note:
                findings.append(_finding("info", "Manifest parsing limitation", manifest_note))
            for perm in permissions:
                if perm in DANGEROUS_PERMISSIONS:
                    sev, explanation = DANGEROUS_PERMISSIONS[perm]
                    findings.append(_finding(sev, "Sensitive permission requested", explanation, perm))
            dex_names = [n for n in names if re.fullmatch(r"classes(?:\d+)?\.dex", n)]
            if not dex_names:
                findings.append(_finding("medium", "No DEX bytecode found", "Expected classes.dex was not present in the archive."))
            for dex in dex_names[:10]:
                # C-3: Check the declared uncompressed size before decompressing.
                dex_info = zf.getinfo(dex)
                if dex_info.file_size > _MAX_DEX_BYTES:
                    findings.append(_finding(
                        "high",
                        "Oversized DEX entry",
                        f"{dex} declares an uncompressed size of {dex_info.file_size // (1024*1024)} MB, "
                        "which exceeds the per-file scan limit. String indicator scan skipped.",
                        dex,
                    ))
                    continue
                blob = zf.read(dex)
                for marker, (sev, description) in SUSPICIOUS_STRINGS.items():
                    if marker in blob:
                        # M-3: Use backslashreplace so non-ASCII future markers are shown losslessly.
                        findings.append(_finding(sev, "Suspicious code indicator", description,
                                                 marker.decode("ascii", "backslashreplace")))
            # M-2: Embedded executables and key material are high-risk structural findings.
            if any(n.startswith("assets/") and n.lower().endswith((".jar", ".dex")) for n in names):
                findings.append(_finding("high", "Additional executable payload", "An executable-looking JAR/DEX file exists under assets/."))
            if any(n.lower().endswith((".pem", ".key", ".p12", ".pfx")) for n in names):
                findings.append(_finding("critical", "Embedded key material", "Archive contains a file with a key/certificate-like extension."))
            if not findings:
                findings.append(_finding("info", "No configured indicators found", "No indicators matched this lightweight static ruleset. This is not proof that the APK is safe."))
    except zipfile.BadZipFile as exc:
        raise ValueError("The APK archive could not be read safely.") from exc

    score = min(100, sum(RISK_POINTS[f["severity"]] for f in findings))
    level = "critical" if score >= 70 else "high" if score >= 35 else "medium" if score >= 15 else "low"
    return {
        "filename": filename[:180], "sha256": sha256, "size_bytes": len(raw),
        "package": package or "Unavailable (binary manifest or missing manifest)",
        "permissions": permissions, "risk_score": score, "risk_level": level,
        "findings": findings,
        "summary": f"{len(findings)} indicator(s) identified; score is a heuristic triage signal, not a malware verdict."
    }
