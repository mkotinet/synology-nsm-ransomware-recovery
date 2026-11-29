"""Authentication, admin RBAC, weekreport/danmin-apps compatible password check, and rate limiter."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import threading
from fastapi import Request

from app.config import ADMIN_PIN
from app.db import Database

# Cryptographic hashes matching weekreport.danminlove.com / danmin-apps ('mvkotinet')
DEFAULT_SCRYPT_HASH = (
    "scrypt:a8310aa290451c16842436c1097ce027:"
    "d1e4ba40ed8e14c91f3dd91011fc8d0e1fd5555d55e1e5fee7845d1016682e65"
    "e60af870a874501258406564bb0c88aef0e638b6434c556c0aa4cb85178fda7d"
)
WEEKREPORT_PBKDF2_SALT = bytes.fromhex(
    "d7bb2e8f61f56ff5356ef8a444f3cc3570af0da45a68422dfc1e925a160536ae"
)
WEEKREPORT_PBKDF2_EXPECTED = bytes.fromhex(
    "649bddd4df75a750b295ca8e9952965e26bd995d76c9abf25bdd0fd33cd35bbc"
)


class SlidingRateLimiter:
    """Thread-safe sliding-window IP rate limiter."""

    def __init__(self, limit: int, window_sec: float = 60.0):
        self.limit = limit
        self.window_sec = window_sec
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        cutoff = now - self.window_sec
        with self._lock:
            list_ts = [t for t in self._hits.get(key, []) if t > cutoff]
            if len(list_ts) >= self.limit:
                self._hits[key] = list_ts
                return False
            list_ts.append(now)
            self._hits[key] = list_ts
            if len(self._hits) > 1000:
                stale = [k for k, v in self._hits.items() if not any(t > cutoff for t in v)]
                for k in stale:
                    del self._hits[k]
            return True


def verify_admin_credentials(username: str, password: str) -> bool:
    """Verify admin credentials using scrypt, weekreport PBKDF2-HMAC-SHA256, or ADMIN_PIN."""
    uname = (username or "").strip()
    pwd = str(password or "")
    if uname not in ("mvkotinet", "단민러브", "admin") or not pwd:
        return False

    # 1) scrypt verification against DEFAULT_SCRYPT_HASH
    try:
        _, salt_hex, expected_hex = DEFAULT_SCRYPT_HASH.split(":")
        derived = hashlib.scrypt(
            pwd.encode("utf-8"), salt=salt_hex.encode("utf-8"), n=16384, r=8, p=1, dklen=64
        )
        expected = bytes.fromhex(expected_hex)
        if hmac.compare_digest(derived, expected):
            return True
    except Exception:
        pass

    # 2) weekreport PBKDF2-HMAC-SHA256 (100,000 iter)
    try:
        dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), WEEKREPORT_PBKDF2_SALT, 100_000, 32)
        if hmac.compare_digest(dk, WEEKREPORT_PBKDF2_EXPECTED):
            return True
    except Exception:
        pass

    # 3) Configured ADMIN_PIN fallback
    if ADMIN_PIN and hmac.compare_digest(pwd.encode("utf-8"), ADMIN_PIN.encode("utf-8")):
        return True

    return False


def get_client_ip(request: Request) -> str:
    """Extract client IP respecting reverse-proxy headers."""
    xff = request.headers.get("x-forwarded-for", "")
    if xff.strip():
        return xff.split(",")[0].strip()
    xri = request.headers.get("x-real-ip", "")
    if xri.strip():
        return xri.strip()
    return request.client.host if request.client else "unknown"


def extract_token(request: Request) -> str:
    """Extract Bearer token from Authorization header or 'token' query param."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.query_params.get("token", "").strip()


def authenticate_request(request: Request, db: Database) -> dict | None:
    """Validate Bearer token or X-Admin-Pin and return session dict or None."""
    pin = request.headers.get("x-admin-pin", "")
    if pin and ADMIN_PIN and hmac.compare_digest(pin.encode("utf-8"), ADMIN_PIN.encode("utf-8")):
        return {"username": "mvkotinet", "role": "admin", "via": "pin"}

    token = extract_token(request)
    if not token:
        return None
    sess = db.get_session(token, time.time())
    return sess


def issue_session_token(db: Database, username: str) -> tuple[str, float]:
    """Generate and persist 30-day session token."""
    token = secrets.token_hex(24)
    expires_ts = time.time() + (30 * 86400)
    db.save_session(token, username, "admin", expires_ts)
    return token, expires_ts
