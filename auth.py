import os
import time
import hmac
import hashlib
import secrets
import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple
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

_RUNTIME_SECRET = secrets.token_hex(32)


def _get_jwt_secret() -> str:
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if env_secret and env_secret != "change_this_to_a_long_random_64_char_secret_key":
        return env_secret
    return _RUNTIME_SECRET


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


def get_client_ip(request: Request) -> str:
    """
    Extracts client IP safely behind Nginx.
    Prioritizes X-Real-IP (overwritten by Nginx with $remote_addr) so attackers cannot
    spoof X-Forwarded-For to bypass login brute-force rate limiting.
    """
    real_ip = request.headers.get("x-real-ip")
    if real_ip and real_ip.strip():
        return real_ip.strip()
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return request.client.host if request.client else "unknown"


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


def create_access_token(username: str, role: str = "admin") -> str:
    expire_minutes = get_jwt_expire_minutes()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict]:
    if not token:
        return None
    try:
        payload = jwt.decode(token, _get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if not payload.get("sub"):
            return None
        return payload
    except jwt.PyJWTError:
        return None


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
    token = websocket.cookies.get(COOKIE_NAME) or websocket.query_params.get("token")
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    return {"username": payload["sub"], "role": payload.get("role", "admin")}
