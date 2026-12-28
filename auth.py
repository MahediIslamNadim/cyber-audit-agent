import os
import time
import hmac
import hashlib
import secrets
import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
import jwt
from fastapi import HTTPException, Request, WebSocket, status
from dotenv import load_dotenv
from database import (
    count_users,
    create_user,
    get_user_by_username,
    update_user_last_login,
)

load_dotenv()
logger = logging.getLogger(__name__)

JWT_ALGORITHM = "HS256"
COOKIE_NAME = "cyber_agent_token"
PBKDF2_ITERATIONS = 310_000

# In-memory brute-force protection with bounded memory pruning
_FAILED_LOGINS: Dict[str, list[float]] = defaultdict(list)
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 300
MAX_TRACKED_IPS = 5000

# In-memory JWT revocation & session invalidation stores (bounded & auto-pruned)
_REVOKED_JTIS: Dict[str, float] = {}
_USER_REVOKED_BEFORE: Dict[str, float] = {}
MAX_REVOKED_TOKENS = 10_000

_RUNTIME_SECRET = secrets.token_hex(32)


class SlidingWindowRateLimiter:
    """Memory-bounded in-process sliding-window rate limiter for API & WebSocket endpoints."""

    def __init__(self, max_requests: int, window_seconds: int, max_keys: int = 5000) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self.max_keys = max(100, int(max_keys))
        self._hits: Dict[str, list[float]] = defaultdict(list)

    def _prune(self, now: float) -> None:
        if len(self._hits) <= self.max_keys:
            return
        expired = [
            key
            for key, timestamps in list(self._hits.items())
            if not any(now - ts < self.window_seconds for ts in timestamps)
        ]
        for key in expired:
            self._hits.pop(key, None)

    def check_and_record(
        self,
        key: str,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> Tuple[bool, int]:
        now = time.time()
        limit = max(1, int(max_requests)) if max_requests is not None else self.max_requests
        window = max(1, int(window_seconds)) if window_seconds is not None else self.window_seconds
        self._prune(now)
        recent = [ts for ts in self._hits[key] if now - ts < window]
        if len(recent) >= limit:
            self._hits[key] = recent
            retry_after = int(window - (now - recent[0]))
            return False, max(1, retry_after)
        recent.append(now)
        self._hits[key] = recent
        return True, 0

    def clear(self) -> None:
        self._hits.clear()


_COPILOT_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)
_WS_CONNECT_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
_WS_MESSAGE_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default)).strip()))
    except ValueError:
        return default


def _get_jwt_secret() -> str:
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if env_secret and env_secret != "change_this_to_a_long_random_64_char_secret_key":
        return env_secret
    return _RUNTIME_SECRET


def _get_jwt_verification_secrets() -> List[str]:
    """Returns active JWT secret followed by any previous secrets configured for key rotation."""
    secrets_list = [_get_jwt_secret()]
    prev_raw = os.getenv("JWT_PREVIOUS_SECRET_KEYS", "").strip()
    if prev_raw:
        for item in prev_raw.split(","):
            candidate = item.strip()
            if (
                candidate
                and candidate != "change_this_to_a_long_random_64_char_secret_key"
                and candidate not in secrets_list
            ):
                secrets_list.append(candidate)
    return secrets_list


def get_jwt_expire_minutes() -> int:
    try:
        return max(15, int(os.getenv("JWT_EXPIRE_MINUTES") or "720"))
    except ValueError:
        return 720


def is_cookie_secure() -> bool:
    return os.getenv("COOKIE_SECURE", "false").lower() == "true"


def hash_password(plain_password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def bootstrap_admin_user() -> None:
    if count_users() > 0:
        return

    username = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
    password = os.getenv("ADMIN_PASSWORD", "").strip()
    if not password:
        password = secrets.token_urlsafe(14)
        logger.warning(
            f"[Auth] ADMIN_PASSWORD not set in .env! Generated one-time admin password for '{username}': {password}"
        )

    create_user(username=username, password_hash=hash_password(password), role="admin")
    logger.info(f"[Auth] Bootstrapped initial admin user '{username}'.")


def _extract_ip_from_headers(headers, fallback_host: str) -> str:
    real_ip = headers.get("x-real-ip")
    if real_ip and real_ip.strip():
        return real_ip.strip()
    forwarded = headers.get("x-forwarded-for")
    if forwarded:
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return fallback_host or "unknown"


def get_client_ip(request: Request) -> str:
    """
    Extracts client IP safely behind Nginx.
    Prioritizes X-Real-IP (overwritten by Nginx with $remote_addr) so attackers cannot
    spoof X-Forwarded-For to bypass login brute-force rate limiting.
    """
    fallback = request.client.host if request.client else "unknown"
    return _extract_ip_from_headers(request.headers, fallback)


def get_websocket_client_ip(websocket: WebSocket) -> str:
    fallback = websocket.client.host if websocket.client else "unknown"
    return _extract_ip_from_headers(websocket.headers, fallback)


def _prune_rate_limit_cache(now: float) -> None:
    if len(_FAILED_LOGINS) <= MAX_TRACKED_IPS:
        return
    expired_ips = [
        ip for ip, timestamps in list(_FAILED_LOGINS.items())
        if not any(now - ts < LOCKOUT_WINDOW_SECONDS for ts in timestamps)
    ]
    for ip in expired_ips:
        _FAILED_LOGINS.pop(ip, None)


def check_login_rate_limit(ip: str) -> Tuple[bool, int]:
    now = time.time()
    _prune_rate_limit_cache(now)
    recent = [ts for ts in _FAILED_LOGINS[ip] if now - ts < LOCKOUT_WINDOW_SECONDS]
    if recent:
        _FAILED_LOGINS[ip] = recent
    else:
        _FAILED_LOGINS.pop(ip, None)
    if len(recent) >= MAX_FAILED_ATTEMPTS:
        retry_after = int(LOCKOUT_WINDOW_SECONDS - (now - recent[0]))
        return False, max(1, retry_after)
    return True, 0


def record_failed_login(ip: str) -> None:
    now = time.time()
    _prune_rate_limit_cache(now)
    _FAILED_LOGINS[ip].append(now)


def clear_failed_logins(ip: str) -> None:
    _FAILED_LOGINS.pop(ip, None)


def check_copilot_rate_limit(key: str) -> Tuple[bool, int]:
    limit = _env_int("COPILOT_RATE_LIMIT_MAX", 20)
    window = _env_int("COPILOT_RATE_LIMIT_WINDOW", 60)
    return _COPILOT_RATE_LIMITER.check_and_record(key, max_requests=limit, window_seconds=window)


def check_ws_connect_rate_limit(ip: str) -> Tuple[bool, int]:
    limit = _env_int("WS_CONNECT_RATE_LIMIT_MAX", 30)
    window = _env_int("WS_CONNECT_RATE_LIMIT_WINDOW", 60)
    return _WS_CONNECT_RATE_LIMITER.check_and_record(ip, max_requests=limit, window_seconds=window)


def check_ws_message_rate_limit(key: str) -> Tuple[bool, int]:
    limit = _env_int("WS_MSG_RATE_LIMIT_MAX", 60)
    window = _env_int("WS_MSG_RATE_LIMIT_WINDOW", 60)
    return _WS_MESSAGE_RATE_LIMITER.check_and_record(key, max_requests=limit, window_seconds=window)


def _prune_revoked_jtis(now: float) -> None:
    if len(_REVOKED_JTIS) <= MAX_REVOKED_TOKENS:
        return
    expired = [jti for jti, exp in list(_REVOKED_JTIS.items()) if exp <= now]
    for jti in expired:
        _REVOKED_JTIS.pop(jti, None)
    if len(_REVOKED_JTIS) > MAX_REVOKED_TOKENS:
        oldest = sorted(_REVOKED_JTIS.items(), key=lambda item: item[1])[: len(_REVOKED_JTIS) - MAX_REVOKED_TOKENS]
        for jti, _ in oldest:
            _REVOKED_JTIS.pop(jti, None)


def is_token_revoked(jti: Optional[str]) -> bool:
    if not jti:
        return False
    exp = _REVOKED_JTIS.get(jti)
    if exp is None:
        return False
    if exp <= time.time():
        _REVOKED_JTIS.pop(jti, None)
        return False
    return True


def revoke_user_tokens(username: str) -> None:
    """Invalidates all JWTs issued for `username` at or before the current timestamp."""
    if username:
        _USER_REVOKED_BEFORE[username.strip()] = time.time()


def reset_security_state() -> None:
    """Resets in-memory rate limiters and revocation caches (primarily for unit tests)."""
    _FAILED_LOGINS.clear()
    _REVOKED_JTIS.clear()
    _USER_REVOKED_BEFORE.clear()
    _COPILOT_RATE_LIMITER.clear()
    _WS_CONNECT_RATE_LIMITER.clear()
    _WS_MESSAGE_RATE_LIMITER.clear()


def create_access_token(username: str, role: str = "admin") -> str:
    expire_minutes = get_jwt_expire_minutes()
    now = datetime.now(timezone.utc)
    iat_ts = time.time()
    payload = {
        "sub": username,
        "role": role,
        "jti": secrets.token_urlsafe(16),
        "iat": iat_ts,
        "exp": int((now + timedelta(minutes=expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict]:
    if not token:
        return None
    payload: Optional[Dict] = None
    for secret in _get_jwt_verification_secrets():
        try:
            payload = jwt.decode(token, secret, algorithms=[JWT_ALGORITHM])
            break
        except jwt.PyJWTError:
            continue
    if not payload or not payload.get("sub"):
        return None

    jti = payload.get("jti")
    if is_token_revoked(jti):
        return None

    username = str(payload["sub"])
    revoked_before = _USER_REVOKED_BEFORE.get(username)
    if revoked_before is not None:
        try:
            issued_at = float(payload.get("iat", 0))
        except (TypeError, ValueError):
            issued_at = 0.0
        if issued_at <= revoked_before:
            return None

    return payload


def revoke_token(token: str) -> bool:
    """Revokes an individual JWT by its `jti` until its natural expiration."""
    payload = decode_access_token(token)
    if not payload:
        return False
    jti = payload.get("jti")
    if not jti:
        return False
    now = time.time()
    _prune_revoked_jtis(now)
    exp = float(payload.get("exp") or (now + get_jwt_expire_minutes() * 60))
    _REVOKED_JTIS[str(jti)] = exp
    return True


def rotate_access_token(token: str) -> Optional[Tuple[str, Dict]]:
    """Validates an active JWT, revokes its old `jti`, and mints a fresh rotated token."""
    payload = decode_access_token(token)
    if not payload:
        return None
    revoke_token(token)
    username = str(payload["sub"])
    role = str(payload.get("role", "admin"))
    new_token = create_access_token(username=username, role=role)
    return new_token, {"username": username, "role": role}


def authenticate_user(username: str, password: str) -> Optional[Dict]:
    user = get_user_by_username(username)
    if not user:
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    update_user_last_login(user["username"])
    return user


def extract_token_from_request(request: Request) -> Optional[str]:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    cookie_token = request.cookies.get(COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()
    return None


def get_optional_user(request: Request) -> Optional[Dict]:
    token = extract_token_from_request(request)
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    return {"username": payload["sub"], "role": payload.get("role", "admin")}


async def require_auth(request: Request) -> Dict:
    user = get_optional_user(request)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def verify_websocket_auth(websocket: WebSocket) -> Optional[Dict]:
    auth_header = websocket.headers.get("authorization", "")
    bearer_token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else None
    token = bearer_token or websocket.cookies.get(COOKIE_NAME) or websocket.query_params.get("token")
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    return {"username": payload["sub"], "role": payload.get("role", "admin")}
