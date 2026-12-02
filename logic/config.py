import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_PATH = BASE_DIR / "instance"


def _resolve_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key

    INSTANCE_PATH.mkdir(parents=True, exist_ok=True)
    os.chmod(INSTANCE_PATH, 0o700)
    key_file = INSTANCE_PATH / "secret_key"

    if key_file.exists():
        existing = key_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    os.chmod(key_file, 0o600)
    return generated


def _resolve_secure_cookie() -> bool:
    raw = os.environ.get("SESSION_COOKIE_SECURE", "").strip().lower()
    if raw in ("1", "true", "yes"):
        return True
    if raw in ("0", "false", "no"):
        return False
    return os.environ.get("FLASK_ENV", "").strip().lower() != "development"


class Config:

    INSTANCE_PATH = INSTANCE_PATH
    DATABASE_PATH = os.environ.get("DATABASE_PATH", str(INSTANCE_PATH / "vault.db"))
    SECRET_KEY = _resolve_secret_key()

    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _resolve_secure_cookie()

    # Flask-WTF CSRF configuration
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_HEADERS = ["X-CSRF-Token", "X-CSRFToken"]

    CONTENT_SECURITY_POLICY = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' https://api.pwnedpasswords.com; "
        "form-action 'self'; "
        "base-uri 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    )
