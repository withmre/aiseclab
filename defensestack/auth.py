"""
auth.py: Session-based authentication for the DefenseStack web interface.

Credentials are loaded from environment variables:
  DS_ADMIN_USER     login username  (default: admin)
  DS_ADMIN_HASH     bcrypt hash of the password
  DS_SECRET_KEY     secret key for session cookie signing

Generate a new hash (bcrypt is in requirements.txt):
  python -c "import bcrypt; print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())"
"""

import os
from functools import wraps

import bcrypt as _bcrypt
from fastapi import Request
from fastapi.responses import RedirectResponse

# Module-level alias read at import time, used by SessionMiddleware init.
# app.py calls load_dotenv() before importing this module, so the value is live.
_raw_secret = os.getenv("DS_SECRET_KEY", "")
if not _raw_secret:
    raise RuntimeError(
        "DS_SECRET_KEY environment variable is required. "
        "Set a strong random secret in your .env file."
    )
if len(_raw_secret) < 32:
    raise RuntimeError(
        "DS_SECRET_KEY must be at least 32 characters long. "
        "Generate a strong random secret (e.g. openssl rand -hex 32)."
    )
SECRET_KEY = _raw_secret


def verify_password(plain: str) -> bool:
    admin_hash = os.getenv("DS_ADMIN_HASH", "")
    if not admin_hash:
        return False
    try:
        return _bcrypt.checkpw(plain.encode(), admin_hash.encode())
    except Exception:
        return False


def is_authenticated(request: Request) -> bool:
    return request.session.get("authenticated") is True


def require_auth(func):
    """Decorator that redirects to /login if the session is not authenticated."""
    @wraps(func)
    async def wrapper(request: Request, *args, **kwargs):
        if not is_authenticated(request):
            return RedirectResponse("/login", status_code=302)
        return await func(request, *args, **kwargs)
    return wrapper
