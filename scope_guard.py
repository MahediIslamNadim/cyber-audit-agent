"""
Scope & Rules-of-Engagement (RoE) Guardrail Engine (RT-1)
=========================================================
Hard pre-execution enforcement layer for authorized Red Teaming operations.
Guarantees fail-closed authorization checks across domains, URLs, IPs/CIDRs,
and local repository targets with:
  - Deny-wins exclusion precedence
  - Wildcard domain matching with strict anti-suffix-spoofing checks
  - IPv4/IPv6 IP & CIDR subnet containment
  - Resolved local path containment (path-traversal safe)
  - Optional UTC testing window enforcement
  - Safe-mode blocking of destructive actions
  - Thread-safe sliding-window rate limiting per engagement
  - Persistent SQLite RoE decision audit log + live EventBus alerts
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import urlparse

from database import get_active_engagement, get_engagement_by_id, log_roe_decision
from event_bus import event_bus

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeViolationError(PermissionError):
    """Raised when an operation violates active Red Team Scope / RoE policy."""

    def __init__(self, decision: "ScopeDecision") -> None:
        self.decision = decision
        super().__init__(
            f"[RoE BLOCKED] Action '{decision.action}' on '{decision.target}' "
            f"denied ({decision.reason})."
        )


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    target: str
    normalized_target: str
    target_type: str
    action: str
    engagement_id: Optional[int] = None
    engagement_name: str = ""
    safe_mode: bool = True
    retry_after_seconds: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def validate_domain_pattern(pattern: str) -> str:
    """Validate and normalize an allow/exclude domain pattern (exact or '*.example.com')."""
    cleaned = (pattern or "").strip().lower().rstrip(".")
    if not cleaned:
        raise ValueError("Domain pattern cannot be empty.")
    if cleaned in ("*", "*.*") or "://" in cleaned or "/" in cleaned:
        raise ValueError(f"Invalid or overly broad domain pattern: '{pattern}'")

    wildcard = cleaned.startswith("*.")
    host = cleaned[2:] if wildcard else cleaned
    labels = host.split(".")
    if len(labels) < 2 and host != "localhost":
        raise ValueError(f"Domain pattern must contain a valid domain suffix: '{pattern}'")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid domain label '{label}' in pattern '{pattern}'")
    return cleaned


def validate_cidr_or_ip(entry: str) -> str:
    """Validate and normalize an IPv4/IPv6 address or CIDR network."""
    cleaned = (entry or "").strip()
    if not cleaned:
        raise ValueError("IP/CIDR entry cannot be empty.")
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR '{entry}': {exc}") from exc
    return str(net)


def _parse_iso_utc(ts: str) -> Optional[datetime]:
    raw = (ts or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_host(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").strip().lower().rstrip(".")
    # Strip path if present without scheme
    host_part = raw.split("/", 1)[0]
    if host_part.startswith("[") and "]" in host_part:
        return host_part[1 : host_part.index("]")].strip().lower()
    if host_part.count(":") == 1:
        host_part = host_part.split(":", 1)[0]
    return host_part.strip().lower().rstrip(".")


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_cidr_literal(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _detect_target_type(target: str, explicit_type: str = "auto") -> str:
    t_type = (explicit_type or "auto").strip().lower()
    if t_type in ("domain", "url", "ip", "cidr", "repo"):
        return t_type
    raw = (target or "").strip()
    if "://" in raw:
        return "url"
    if _is_cidr_literal(raw):
        return "cidr"
    if _is_ip_literal(raw):
        return "ip"
    if raw.startswith(("/", "./", "../", "~")) or "\\" in raw:
        return "repo"
    return "domain"


def _domain_matches(host: str, pattern: str) -> bool:
    norm_host = (host or "").strip().lower().rstrip(".")
    norm_pat = (pattern or "").strip().lower().rstrip(".")
    if not norm_host or not norm_pat:
        return False
    if norm_pat.startswith("*."):
        suffix = norm_pat[2:]
        # Strict subdomain match: prevents 'evil-example.com' from matching '*.example.com'
        return norm_host.endswith("." + suffix) and len(norm_host) > len(suffix) + 1
    return norm_host == norm_pat


def _ip_or_cidr_in_network(target_str: str, allowed_entry: str) -> bool:
    try:
        allowed_net = ipaddress.ip_network(allowed_entry.strip(), strict=False)
    except ValueError:
        return False

    try:
        if "/" in target_str:
            target_net = ipaddress.ip_network(target_str.strip(), strict=False)
            return target_net.version == allowed_net.version and target_net.subnet_of(allowed_net)
        addr = ipaddress.ip_address(target_str.strip())
        return addr.version == allowed_net.version and addr in allowed_net
    except ValueError:
        return False


def _path_in_allowed_repo(target_path: str, allowed_repo: str) -> bool:
    if not target_path or not allowed_repo:
        return False
    try:
        base = Path(allowed_repo).expanduser().resolve()
        candidate = Path(target_path).expanduser().resolve()
        return candidate.is_relative_to(base)
    except Exception:
        return False


def _matches_exclusion(target: str, normalized_host: str, target_type: str, excluded: List[str]) -> bool:
    raw_lower = (target or "").strip().lower()
    for entry in excluded:
        rule = (entry or "").strip()
        if not rule:
            continue
        rule_lower = rule.lower()

        if target_type == "repo":
            if _path_in_allowed_repo(target, rule):
                return True
            continue

        # Direct URL prefix match (do not widen path-scoped URL exclusions to whole host)
        if "://" in rule_lower:
            if raw_lower.startswith(rule_lower):
                return True
            continue

        # IP / CIDR exclusion match
        if _is_ip_literal(normalized_host) or _is_cidr_literal(normalized_host):
            if _ip_or_cidr_in_network(normalized_host, rule):
                return True
            continue

        # Domain / wildcard exclusion match
        rule_host = _extract_host(rule_lower) if "://" in rule_lower else rule_lower
        if _domain_matches(normalized_host, rule_host):
            return True

    return False


class ScopeGuard:
    """Enforces Red Teaming Scope & Rules-of-Engagement (RoE) policies before tool execution."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rate_windows: Dict[int, Deque[float]] = {}

    def reset_rate_limits(self) -> None:
        with self._lock:
            self._rate_windows.clear()

    def _consume_rate_limit(self, engagement_id: int, max_per_min: int) -> tuple[bool, int]:
        limit = max(1, int(max_per_min))
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._rate_windows.setdefault(engagement_id, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(60.0 - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def _record_decision(self, decision: ScopeDecision, actor: str, log_decision: bool) -> ScopeDecision:
        if log_decision:
            try:
                log_roe_decision(
                    engagement_id=decision.engagement_id or 0,
                    actor=actor,
                    action=decision.action,
                    target=decision.target,
                    target_type=decision.target_type,
                    allowed=decision.allowed,
                    reason=decision.reason,
                )
            except Exception:
                pass
        if not decision.allowed:
            event_bus.emit(
                event_type="roe_blocked",
                source="ScopeGuard",
                message=(
                    f"Blocked '{decision.action}' on '{decision.target}' "
                    f"[{decision.reason}] (engagement={decision.engagement_name or 'none'})."
                ),
                level="warn",
                meta=decision.to_dict(),
            )
        return decision

    def check_target(
        self,
        target: str,
        target_type: str = "auto",
        action: str = "recon",
        destructive: bool = False,
        engagement_id: Optional[int] = None,
        consume_rate_limit: bool = True,
        actor: str = "system",
        log_decision: bool = True,
        now_utc: Optional[datetime] = None,
    ) -> ScopeDecision:
        clean_target = (target or "").strip()
        detected_type = _detect_target_type(clean_target, target_type)
        normalized = clean_target if detected_type == "repo" else _extract_host(clean_target)
        if detected_type == "cidr":
            normalized = clean_target

        engagement = (
            get_engagement_by_id(engagement_id)
            if engagement_id is not None
            else get_active_engagement()
        )
        if not engagement:
            return self._record_decision(
                ScopeDecision(
                    allowed=False,
                    reason="no_active_engagement",
                    target=clean_target,
                    normalized_target=normalized,
                    target_type=detected_type,
                    action=action,
                ),
                actor=actor,
                log_decision=log_decision,
            )

        eng_id = int(engagement["id"])
        eng_name = str(engagement["name"])
        safe_mode = bool(engagement.get("safe_mode", True))

        if not clean_target:
            return self._record_decision(
                ScopeDecision(
                    allowed=False,
                    reason="empty_target",
                    target=clean_target,
                    normalized_target=normalized,
                    target_type=detected_type,
                    action=action,
                    engagement_id=eng_id,
                    engagement_name=eng_name,
                    safe_mode=safe_mode,
                ),
                actor=actor,
                log_decision=log_decision,
            )

        # 1. Testing window enforcement
        current_utc = now_utc or datetime.now(timezone.utc)
        start_dt = _parse_iso_utc(engagement.get("window_start_utc") or "")
        end_dt = _parse_iso_utc(engagement.get("window_end_utc") or "")
        if (start_dt and current_utc < start_dt) or (end_dt and current_utc > end_dt):
            return self._record_decision(
                ScopeDecision(
                    allowed=False,
                    reason="outside_testing_window",
                    target=clean_target,
                    normalized_target=normalized,
                    target_type=detected_type,
                    action=action,
                    engagement_id=eng_id,
                    engagement_name=eng_name,
                    safe_mode=safe_mode,
                ),
                actor=actor,
                log_decision=log_decision,
            )

        # 2. Safe-mode enforcement
        if safe_mode and destructive:
            return self._record_decision(
                ScopeDecision(
                    allowed=False,
                    reason="blocked_by_safe_mode",
                    target=clean_target,
                    normalized_target=normalized,
                    target_type=detected_type,
                    action=action,
                    engagement_id=eng_id,
                    engagement_name=eng_name,
                    safe_mode=safe_mode,
                ),
                actor=actor,
                log_decision=log_decision,
            )

        # 3. Deny-wins exclusion list
        excluded_targets: List[str] = engagement.get("excluded_targets") or []
        if _matches_exclusion(clean_target, normalized, detected_type, excluded_targets):
            return self._record_decision(
                ScopeDecision(
                    allowed=False,
                    reason="excluded_target",
                    target=clean_target,
                    normalized_target=normalized,
                    target_type=detected_type,
                    action=action,
                    engagement_id=eng_id,
                    engagement_name=eng_name,
                    safe_mode=safe_mode,
                ),
                actor=actor,
                log_decision=log_decision,
            )

        # 4. Allowlist enforcement
        in_allowlist = False
        allowed_domains: List[str] = engagement.get("allowed_domains") or []
        allowed_cidrs: List[str] = engagement.get("allowed_cidrs") or []
        allowed_repos: List[str] = engagement.get("allowed_repos") or []

        if detected_type == "repo":
            in_allowlist = any(_path_in_allowed_repo(clean_target, repo) for repo in allowed_repos)
        elif detected_type in ("ip", "cidr") or _is_ip_literal(normalized):
            in_allowlist = any(_ip_or_cidr_in_network(normalized, cidr) for cidr in allowed_cidrs)
        else:
            in_allowlist = any(_domain_matches(normalized, pat) for pat in allowed_domains)

        if not in_allowlist:
            return self._record_decision(
                ScopeDecision(
                    allowed=False,
                    reason="not_in_allowlist",
                    target=clean_target,
                    normalized_target=normalized,
                    target_type=detected_type,
                    action=action,
                    engagement_id=eng_id,
                    engagement_name=eng_name,
                    safe_mode=safe_mode,
                ),
                actor=actor,
                log_decision=log_decision,
            )

        # 5. Sliding-window rate limit
        if consume_rate_limit:
            max_rpm = int(engagement.get("max_requests_per_min") or 30)
            within_limit, retry_after = self._consume_rate_limit(eng_id, max_rpm)
            if not within_limit:
                return self._record_decision(
                    ScopeDecision(
                        allowed=False,
                        reason="rate_limit_exceeded",
                        target=clean_target,
                        normalized_target=normalized,
                        target_type=detected_type,
                        action=action,
                        engagement_id=eng_id,
                        engagement_name=eng_name,
                        safe_mode=safe_mode,
                        retry_after_seconds=retry_after,
                    ),
                    actor=actor,
                    log_decision=log_decision,
                )

        return self._record_decision(
            ScopeDecision(
                allowed=True,
                reason="allowed",
                target=clean_target,
                normalized_target=normalized,
                target_type=detected_type,
                action=action,
                engagement_id=eng_id,
                engagement_name=eng_name,
                safe_mode=safe_mode,
            ),
            actor=actor,
            log_decision=log_decision,
        )

    def assert_in_scope(
        self,
        target: str,
        target_type: str = "auto",
        action: str = "recon",
        destructive: bool = False,
        engagement_id: Optional[int] = None,
        actor: str = "system",
    ) -> ScopeDecision:
        decision = self.check_target(
            target=target,
            target_type=target_type,
            action=action,
            destructive=destructive,
            engagement_id=engagement_id,
            consume_rate_limit=True,
            actor=actor,
            log_decision=True,
        )
        if not decision.allowed:
            raise ScopeViolationError(decision)
        return decision


scope_guard = ScopeGuard()
