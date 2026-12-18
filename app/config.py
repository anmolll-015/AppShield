"""Environment-backed configuration with safe local defaults."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# M-1: Pass a str to os.getenv's default, not a Path object.  os.getenv's
# second argument must be a string; passing a Path works accidentally but is
# semantically wrong and silently misbehaves if the env var is set to "".
DATA_DIR = Path(os.getenv("APPSHIELD_DATA_DIR", str(BASE_DIR / "data" / "runtime")))
MAX_UPLOAD_MB = int(os.getenv("APPSHIELD_MAX_UPLOAD_MB", "100"))

# L-1: HOST and PORT are read from the environment for external tooling /
# documentation purposes.  They are NOT applied programmatically to the
# uvicorn server in this file; pass them on the CLI instead:
#   uvicorn app.main:app --host $APPSHIELD_HOST --port $APPSHIELD_PORT
HOST = os.getenv("APPSHIELD_HOST", "127.0.0.1")
PORT = int(os.getenv("APPSHIELD_PORT", "8000"))
