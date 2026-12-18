# Setup and verification
## Windows
Install Python 3.11+, open PowerShell in the repository, then:
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/make_sample.py
uvicorn app.main:app --reload
```
## macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/make_sample.py
uvicorn app.main:app --reload
```
Visit `http://127.0.0.1:8000`, upload `data/samples/synthetic-demo.apk`, and inspect the result. Run `pytest -q`.
## Docker
Run `docker compose up --build`; visit port 8000. Stop with Ctrl+C and `docker compose down`.
## Troubleshooting
- `python-multipart` missing: activate the correct venv and reinstall requirements.
- Port in use: set `APPSHIELD_PORT` for local uvicorn or change the Compose port mapping.
- Manifest limitation: synthetic demo has readable XML; real APKs generally use binary AXML and need the roadmap parser.
- Upload rejected: confirm `.apk` extension and server upload limit.
