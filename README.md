# AppShield
**Inspect Android APK packages before installation.** A local-first static analysis demo for mobile application security.

> AppShield does not install or execute APKs. It checks archive structure, readable Android manifest permissions, and a small set of byte-string indicators. It is an educational triage tool—not antivirus software or a safety guarantee.

## Features
- APK ZIP validation, size/entry limits, SHA-256 fingerprint.
- Permission risk checks when `AndroidManifest.xml` is readable XML.
- Selected DEX string indicators and suspicious embedded executable/key files.
- Heuristic risk score, findings report, responsive dashboard and JSON API.
- Docker deployment as a non-root, read-only container.

## Architecture
```mermaid
flowchart LR
 U[User uploads APK] --> V[FastAPI validation]
 V --> Z[ZIP structure inspection]
 Z --> M[Manifest permission parser]
 Z --> D[DEX string indicator scan]
 M --> E[Risk scoring and findings]
 D --> E
 E --> R[JSON report]
 R --> W[AppShield web dashboard]
```

## Stack
| Component | Technology | Reason |
|---|---|---|
| API | Python + FastAPI | Fast local setup and typed HTTP interface |
| Analysis | Python stdlib | No external malware service required |
| UI | HTML/CSS/JavaScript | Lightweight responsive dashboard |
| Tests | pytest + FastAPI TestClient | Repeatable local validation |
| Deployment | Docker Compose | Reproducible isolated demo |

## Quickstart
Python 3.11+ recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000. API health: `/api/health`.

### Docker
```bash
docker compose up --build
```

## API
```bash
curl -F "file=@sample.apk" http://127.0.0.1:8000/api/scan
```
`POST /api/scan` accepts multipart field `file`; `GET /api/health` reports service status. Interactive API docs are available at `/docs`.

## Testing
```bash
pytest -q
```

## Analysis limits
Many production APKs use Android's binary AXML manifest format. This lightweight version explicitly reports when the manifest cannot be parsed; it does not guess permissions. The DEX scan is a byte-string heuristic and can miss obfuscated, encrypted, native, or dynamically loaded behavior. A clean report does not establish that an APK is benign. Use a dedicated sandbox, reputable mobile security tooling, and human review for consequential decisions.

## Threat model (STRIDE summary)
| Threat | Example | Mitigation in this demo |
|---|---|---|
| Spoofing | Misleading filename | Validate archive signature, not extension alone |
| Tampering | Malformed ZIP | ZIP parser errors handled; bounded archive entries/size |
| Repudiation | Untraceable sample | SHA-256 fingerprint in report |
| Information disclosure | Uploaded private APK | Local processing; do not expose service publicly |
| Denial of service | ZIP bomb / huge archive | Upload, entry-count and uncompressed-size limits |
| Elevation of privilege | APK execution | APK is never installed or executed |

## Framework mapping
- NIST CSF 2.0: Protect / Detect (supporting analysis only).
- OWASP MASVS: permission and platform interaction review (partial coverage).
- CWE-20: input validation; CWE-400: resource consumption controls.
- MITRE ATT&CK Mobile: permissions and suspicious code indicators are contextual clues, not technique attribution.

## Demo (5 minutes)
1. Start the server and open the dashboard.
2. Upload a known test APK from a controlled lab or use the included synthetic archive generator.
3. Review the risk score, permission list, findings and SHA-256.
4. Explain the manifest limitation for binary AXML and the importance of false-positive review.
5. Show `/docs` and run `pytest -q`.

## Repository map
- `app/`: API, configuration, static analyzer.
- `web/`: dashboard assets.
- `tests/`: unit and API tests.
- `scripts/`: safe synthetic APK generator.
- `data/`: synthetic-only samples and runtime location.
- `docs/`: setup, threat model and demo guide.
- `.github/workflows/`: CI test workflow.

## Roadmap
- v1.1: optional Androguard-backed binary AXML parser, signing metadata and exportable PDF report.
- v2.0: isolated sandbox integration, rule packs, user authentication and team review workflow.

## Ethical use
Use only APKs you are authorized to analyze. Do not install suspicious samples on personal devices. This project is for education and defensive security research. It is not a substitute for professional mobile threat analysis.
