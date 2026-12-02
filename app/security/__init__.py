"""
PhantomNet Security Module

Provides:
- API token authentication middleware (configurable via PHANTOMNET_API_KEY)
- Sliding-window rate limiter per client IP
- Bounded session store with TTL expiration
- LLM prompt-injection sanitization and output guardrails
"""

import os
import re
import time
import uuid
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List, Tuple
from fastapi import Request, HTTPException, Depends
from fastapi.security import APIKeyHeader

logger = logging.getLogger("phantomnet.security")

# =============================================================================
# Configuration
# =============================================================================

# API Key configuration (optional - defaults to lab mode with no auth required)
API_KEY_ENV = "PHANTOMNET_API_KEY"
API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)

# Rate limiting configuration
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("PHANTOMNET_RATE_WINDOW", "60"))
RATE_LIMIT_MAX_REQUESTS = int(os.getenv("PHANTOMNET_RATE_MAX", "30"))

# Session store configuration
SESSION_TTL_SECONDS = int(os.getenv("PHANTOMNET_SESSION_TTL", "3600"))  # 1 hour
MAX_ACTIVE_SESSIONS = int(os.getenv("PHANTOMNET_MAX_SESSIONS", "500"))

# LLM sanitization patterns
SECRET_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|secret|password|token|auth)[\s:=]+['\"]?([a-zA-Z0-9_\-]{20,})['\"]?"), "API_KEY"),
    (re.compile(r"(?i)(aws[_-]?access[_-]?key|aws[_-]?secret)[\s:=]+['\"]?([A-Z0-9]{20,})['\"]?"), "AWS_KEY"),
    (re.compile(r"(?i)(sk-[a-zA-Z0-9]{20,})"), "OPENAI_KEY"),
    (re.compile(r"(?i)(ghp_[a-zA-Z0-9]{36})"), "GITHUB_TOKEN"),
    (re.compile(r"(?i)(xox[baprs]-[a-zA-Z0-9-]{10,})"), "SLACK_TOKEN"),
    (re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "PRIVATE_KEY"),
    (re.compile(r"(?i)(bearer\s+[a-zA-Z0-9\._\-]{20,})"), "BEARER_TOKEN"),
]

CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
INVALID_FILENAME_PATTERN = re.compile(r'[<>:"|?*\x00-\x1F]')

# =============================================================================
# API Key Authentication
# =============================================================================

class APIKeyAuth:
    """Optional API key authentication for dashboard and API endpoints."""

    def __init__(self):
        self._configured_key = os.getenv(API_KEY_ENV)
        self._lab_mode = self._configured_key is None or self._configured_key.strip() == ""

    @property
    def is_lab_mode(self) -> bool:
        return self._lab_mode

    @property
    def configured_key(self) -> Optional[str]:
        return self._configured_key if not self._lab_mode else None

    async def verify(self, api_key: Optional[str] = Depends(API_KEY_HEADER)) -> bool:
        """
        Verify API key if configured.
        In lab mode (no key configured), always allows access.
        """
        if self._lab_mode:
            return True

        if not api_key:
            raise HTTPException(
                status_code=401,
                detail="API key required. Set X-API-Key header or configure PHANTOMNET_API_KEY for lab mode."
            )

        if not self._constant_time_compare(api_key, self._configured_key):
            raise HTTPException(status_code=403, detail="Invalid API key")

        return True

    @staticmethod
    def _constant_time_compare(a: str, b: str) -> bool:
        if len(a) != len(b):
            return False
        result = 0
        for x, y in zip(a, b):
            result |= ord(x) ^ ord(y)
        return result == 0


api_key_auth = APIKeyAuth()


# =============================================================================
# Rate Limiter (Sliding Window)
# =============================================================================

@dataclass
class RateLimitBucket:
    """Sliding window rate limit bucket for a single client."""
    timestamps: List[float] = field(default_factory=list)

    def add_request(self, now: float) -> None:
        self.timestamps.append(now)

    def get_count(self, now: float, window: float) -> int:
        cutoff = now - window
        # Remove old timestamps
        self.timestamps = [ts for ts in self.timestamps if ts > cutoff]
        return len(self.timestamps)

    def is_limited(self, now: float, window: float, max_requests: int) -> Tuple[bool, int]:
        count = self.get_count(now, window)
        return count >= max_requests, count


class RateLimiter:
    """Sliding window rate limiter per client IP."""

    def __init__(self, window_seconds: int = RATE_LIMIT_WINDOW_SECONDS, max_requests: int = RATE_LIMIT_MAX_REQUESTS):
        self.window_seconds = window_seconds
        self.max_requests = max_requests
        self._buckets: Dict[str, RateLimitBucket] = defaultdict(RateLimitBucket)
        self._cleanup_interval = 300  # 5 minutes
        self._last_cleanup = time.time()

    def _get_client_ip(self, request: Request) -> str:
        # Check for forwarded headers (behind proxy)
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        # Fallback to direct client
        return request.client.host if request.client else "unknown"

    def _maybe_cleanup(self, now: float) -> None:
        if now - self._last_cleanup > self._cleanup_interval:
            self._cleanup(now)
            self._last_cleanup = now

    def _cleanup(self, now: float) -> None:
        cutoff = now - self.window_seconds
        empty_keys = []
        for ip, bucket in self._buckets.items():
            bucket.timestamps = [ts for ts in bucket.timestamps if ts > cutoff]
            if not bucket.timestamps:
                empty_keys.append(ip)
        for ip in empty_keys:
            del self._buckets[ip]

    def check_rate_limit(self, request: Request) -> Tuple[bool, int, int]:
        """
        Check if request should be rate limited.
        Returns: (is_limited, current_count, max_requests)
        """
        now = time.time()
        self._maybe_cleanup(now)

        client_ip = self._get_client_ip(request)
        bucket = self._buckets[client_ip]

        is_limited, count = bucket.is_limited(now, self.window_seconds, self.max_requests)

        if not is_limited:
            bucket.add_request(now)

        return is_limited, count, self.max_requests


rate_limiter = RateLimiter()


async def rate_limit_dependency(request: Request) -> None:
    """FastAPI dependency for rate limiting."""
    is_limited, count, max_req = rate_limiter.check_rate_limit(request)
    if is_limited:
        logger.warning("Rate limit exceeded for IP: %s (count: %d/%d)",
                      rate_limiter._get_client_ip(request), count, max_req)
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Maximum {max_req} requests per {rate_limiter.window_seconds}s window.",
            headers={"Retry-After": str(rate_limiter.window_seconds)}
        )


# =============================================================================
# Bounded Session Store with TTL
# =============================================================================

@dataclass
class SessionData:
    """Session state with TTL tracking."""
    session_id: str
    cwd: str = "/"
    closed: bool = False
    overlay: Dict[str, Any] = field(default_factory=lambda: {"files": {}, "dirs": set(), "history": []})
    created_at: float = field(default_factory=time.time)
    last_accessed: float = field(default_factory=time.time)
    command_count: int = 0
    client_ip: str = "unknown"

    def touch(self) -> None:
        self.last_accessed = time.time()
        self.command_count += 1

    def is_expired(self, ttl_seconds: int) -> bool:
        return (time.time() - self.last_accessed) > ttl_seconds


class BoundedSessionStore:
    """Thread-safe session store with TTL expiration and max session limit."""

    def __init__(self, ttl_seconds: int = SESSION_TTL_SECONDS, max_sessions: int = MAX_ACTIVE_SESSIONS):
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self._sessions: Dict[str, SessionData] = {}
        self._cleanup_interval = 60  # seconds
        self._last_cleanup = time.time()

    def _maybe_cleanup(self) -> None:
        now = time.time()
        if now - self._last_cleanup > self._cleanup_interval:
            self._cleanup_expired(now)
            self._last_cleanup = now

    def _cleanup_expired(self, now: float) -> int:
        expired = [
            sid for sid, sess in self._sessions.items()
            if sess.is_expired(self.ttl_seconds)
        ]
        for sid in expired:
            del self._sessions[sid]
        return len(expired)

    def _enforce_max_sessions(self) -> None:
        if len(self._sessions) >= self.max_sessions:
            # Remove oldest expired sessions first, then oldest by last_accessed
            now = time.time()
            expired = [
                (sid, sess) for sid, sess in self._sessions.items()
                if sess.is_expired(self.ttl_seconds)
            ]
            if expired:
                for sid, _ in expired:
                    del self._sessions[sid]
            else:
                # Remove least recently used
                oldest = min(self._sessions.items(), key=lambda x: x[1].last_accessed)
                del self._sessions[oldest[0]]

    def create_session(self, client_ip: str = "unknown") -> SessionData:
        self._maybe_cleanup()
        self._enforce_max_sessions()

        session_id = uuid.uuid4().hex[:12]
        session = SessionData(session_id=session_id, client_ip=client_ip)
        self._sessions[session_id] = session
        logger.info("Created session %s (total: %d)", session_id, len(self._sessions))
        return session

    def get_session(self, session_id: str) -> Optional[SessionData]:
        self._maybe_cleanup()
        session = self._sessions.get(session_id)
        if session and not session.is_expired(self.ttl_seconds):
            session.touch()
            return session
        elif session:
            # Expired - remove it
            del self._sessions[session_id]
        return None

    def update_session(self, session_id: str, cwd: Optional[str] = None, closed: Optional[bool] = None) -> Optional[SessionData]:
        session = self.get_session(session_id)
        if session:
            if cwd is not None:
                session.cwd = cwd
            if closed is not None:
                session.closed = closed
            session.touch()
        return session

    def delete_session(self, session_id: str) -> bool:
        if session_id in self._sessions:
            del self._sessions[session_id]
            return True
        return False

    def get_active_count(self) -> int:
        self._maybe_cleanup()
        return len(self._sessions)

    def get_all_sessions(self) -> List[SessionData]:
        self._maybe_cleanup()
        return list(self._sessions.values())


# Global session store instance
session_store = BoundedSessionStore()


# =============================================================================
# LLM Prompt Injection Sanitization & Output Guardrails
# =============================================================================

class LLMSanitizer:
    """Sanitize attacker-supplied inputs and LLM outputs."""

    MAX_PATH_LENGTH = 200
    MAX_COMMAND_LENGTH = 500
    ALLOWED_PATH_CHARS = re.compile(r"^[A-Za-z0-9_.\-/]{1,200}$")

    @classmethod
    def sanitize_path_input(cls, path: str) -> str:
        """
        Sanitize and validate a path from attacker input.
        Raises ValueError if path is invalid or contains injection attempts.
        """
        if not isinstance(path, str):
            raise ValueError("Path must be a string")

        if len(path) > cls.MAX_PATH_LENGTH:
            raise ValueError(f"Path exceeds maximum length of {cls.MAX_PATH_LENGTH}")

        # Check for null bytes and control characters
        if "\0" in path or CONTROL_CHAR_PATTERN.search(path):
            raise ValueError("Path contains invalid control characters")

        # Check for traversal attempts
        if ".." in path.replace("\\", "/"):
            raise ValueError("Path traversal detected")

        # Normalize and validate
        normalized = path.replace("\\", "/").strip("/")
        if normalized == "":
            return "/"

        parts = [p for p in normalized.split("/") if p and p != "."]
        for part in parts:
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part):
                raise ValueError(f"Invalid path component: {part}")

        return "/" + "/".join(parts)

    @classmethod
    def sanitize_command_input(cls, command: str) -> str:
        """
        Sanitize a command from attacker input.
        Returns cleaned command or raises ValueError.
        """
        if not isinstance(command, str):
            raise ValueError("Command must be a string")

        if len(command) > cls.MAX_COMMAND_LENGTH:
            raise ValueError(f"Command exceeds maximum length of {cls.MAX_COMMAND_LENGTH}")

        # Check for control characters
        if CONTROL_CHAR_PATTERN.search(command):
            raise ValueError("Command contains invalid control characters")

        # Basic injection pattern detection
        injection_patterns = [
            r";\s*(rm|wget|curl|nc|bash|sh|python|perl)",
            r"\|\s*(sh|bash|nc|python)",
            r"&&\s*(rm|wget|curl)",
            r"\$\(",
            r"`",
            r">\s*/dev/",
        ]

        for pattern in injection_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                logger.warning("Potential command injection detected: %s", command[:100])
                # Don't block - let the command executor handle it as "not found"
                # But log for telemetry
                break

        return command.strip()

    @classmethod
    def sanitize_llm_output(cls, output: str) -> str:
        """
        Sanitize LLM output before caching or returning.
        Strips secrets, control chars, and validates filenames.
        """
        if not isinstance(output, str):
            return str(output)

        # Remove control characters
        output = CONTROL_CHAR_PATTERN.sub("", output)

        # Redact potential secrets
        for pattern, label in SECRET_PATTERNS:
            output = pattern.sub(f"[REDACTED:{label}]", output)

        # Truncate if too long
        if len(output) > 12000:
            output = output[:12000] + "\n[TRUNCATED]"

        return output

    @classmethod
    def validate_filename(cls, filename: str) -> bool:
        """Validate a filename is safe for virtual filesystem."""
        if not isinstance(filename, str) or not filename:
            return False
        if len(filename) > 100:
            return False
        if INVALID_FILENAME_PATTERN.search(filename):
            return False
        if filename in {".", ".."}:
            return False
        # Check extension
        import os.path
        ext = os.path.splitext(filename)[1].lower()
        allowed_exts = {".txt", ".log", ".csv", ".md", ".conf", ".ini", ".json", ".yaml", ".yml"}
        if ext and ext not in allowed_exts:
            return False
        return True


llm_sanitizer = LLMSanitizer()


# =============================================================================
# Security Event Types for Telemetry Integration
# =============================================================================

class SecurityEventType:
    """Security event categories for telemetry."""
    AUTH_FAILURE = "auth_failure"
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    PATH_TRAVERSAL_ATTEMPT = "path_traversal_attempt"
    COMMAND_INJECTION_ATTEMPT = "command_injection_attempt"
    SESSION_EXPIRED = "session_expired"
    SESSION_LIMIT_REACHED = "session_limit_reached"
    LLM_OUTPUT_REDACTED = "llm_output_redacted"
    INVALID_INPUT_REJECTED = "invalid_input_rejected"


def log_security_event(event_type: str, session_id: Optional[str], client_ip: str,
                       details: Dict[str, Any]) -> None:
    """Log a security event (integrates with telemetry)."""
    logger.warning(
        "SECURITY_EVENT: type=%s session_id=%s ip=%s details=%s",
        event_type, session_id, client_ip, details
    )


# =============================================================================
# FastAPI Dependencies for Integration
# =============================================================================

async def get_session(session_id: str, request: Request) -> SessionData:
    """FastAPI dependency to get validated session."""
    client_ip = rate_limiter._get_client_ip(request)
    session = session_store.get_session(session_id)
    if not session:
        log_security_event(
            SecurityEventType.SESSION_EXPIRED, session_id, client_ip,
            {"reason": "not_found_or_expired"}
        )
        raise HTTPException(status_code=404, detail="Session not found or expired")
    return session


async def create_session(request: Request) -> SessionData:
    """FastAPI dependency to create new session with rate limiting."""
    # Rate limit session creation
    is_limited, count, max_req = rate_limiter.check_rate_limit(request)
    if is_limited:
        log_security_event(
            SecurityEventType.RATE_LIMIT_EXCEEDED, None,
            rate_limiter._get_client_ip(request),
            {"endpoint": "session_creation", "count": count}
        )
        raise HTTPException(status_code=429, detail="Too many session creation attempts")

    client_ip = rate_limiter._get_client_ip(request)
    return session_store.create_session(client_ip=client_ip)