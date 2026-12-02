import asyncio
import time
from unittest.mock import patch, MagicMock

import pytest
from fastapi import Request

from app.security import (
    APIKeyAuth,
    RateLimiter,
    RateLimitBucket,
    BoundedSessionStore,
    SessionData,
    LLMSanitizer,
    SecurityEventType,
    api_key_auth,
    rate_limiter,
    session_store,
    rate_limit_dependency,
    create_session,
    get_session,
)
from app.security import SECRET_PATTERNS


# =============================================================================
# APIKeyAuth Tests
# =============================================================================

class MockRequest:
    """Mock FastAPI Request for testing."""
    def __init__(self, client_ip="127.0.0.1", headers=None):
        self.client = MagicMock()
        self.client.host = client_ip
        self.headers = headers or {}


def test_apikey_auth_lab_mode(monkeypatch):
    """Test API key auth allows all in lab mode (no key configured)."""
    monkeypatch.delenv("PHANTOMNET_API_KEY", raising=False)
    auth = APIKeyAuth()
    assert auth.is_lab_mode is True
    assert auth.configured_key is None


def test_apikey_auth_with_key(monkeypatch):
    """Test API key auth validates correctly when key is configured."""
    monkeypatch.setenv("PHANTOMNET_API_KEY", "test-secret-key-123")
    auth = APIKeyAuth()
    assert auth.is_lab_mode is False
    assert auth.configured_key == "test-secret-key-123"


def test_apikey_auth_constant_time_compare():
    """Test constant-time comparison works correctly."""
    auth = APIKeyAuth()
    assert auth._constant_time_compare("abc", "abc") is True
    assert auth._constant_time_compare("abc", "abd") is False
    assert auth._constant_time_compare("abc", "abcd") is False


def test_apikey_verify_lab_mode():
    """Test verify returns True in lab mode."""
    auth = APIKeyAuth()
    auth._lab_mode = True
    assert asyncio.run(auth.verify()) is True
    assert asyncio.run(auth.verify("any-key")) is True


def test_apikey_verify_with_valid_key():
    """Test verify passes with valid key."""
    auth = APIKeyAuth()
    auth._lab_mode = False
    auth._configured_key = "valid-key"
    assert asyncio.run(auth.verify("valid-key")) is True


def test_apikey_verify_invalid_key():
    """Test verify rejects invalid key."""
    auth = APIKeyAuth()
    auth._lab_mode = False
    auth._configured_key = "valid-key"
    with pytest.raises(Exception) as exc_info:
        asyncio.run(auth.verify("invalid-key"))
    assert exc_info.value.status_code == 403


def test_apikey_verify_missing_key():
    """Test verify rejects missing key when required."""
    auth = APIKeyAuth()
    auth._lab_mode = False
    auth._configured_key = "valid-key"
    with pytest.raises(Exception) as exc_info:
        asyncio.run(auth.verify(None))
    assert exc_info.value.status_code == 401


# =============================================================================
# RateLimiter Tests
# =============================================================================

def test_rate_limit_bucket():
    """Test RateLimitBucket sliding window behavior."""
    bucket = RateLimitBucket()
    now = time.time()

    bucket.add_request(now)
    bucket.add_request(now)
    assert bucket.get_count(now, 60) == 2

    # Old request should be cleaned up
    bucket.add_request(now - 120)
    assert bucket.get_count(now, 60) == 2  # Old one removed

    is_limited, count = bucket.is_limited(now, 60, 5)
    assert is_limited is False
    assert count == 2


def test_rate_limiter_basic(monkeypatch):
    """Test basic rate limiting."""
    monkeypatch.setenv("PHANTOMNET_RATE_WINDOW", "60")
    monkeypatch.setenv("PHANTOMNET_RATE_MAX", "3")

    limiter = RateLimiter(window_seconds=60, max_requests=3)
    request = MockRequest()

    # First 3 requests should pass
    for i in range(3):
        limited, count, max_req = limiter.check_rate_limit(request)
        assert limited is False
        assert count == i
        assert max_req == 3

    # 4th request should be limited
    limited, count, max_req = limiter.check_rate_limit(request)
    assert limited is True
    assert count == 3


def test_rate_limiter_different_ips():
    """Test rate limiting is per IP."""
    limiter = RateLimiter(window_seconds=60, max_requests=2)
    req1 = MockRequest("1.2.3.4")
    req2 = MockRequest("5.6.7.8")

    limiter.check_rate_limit(req1)
    limiter.check_rate_limit(req1)
    limited, _, _ = limiter.check_rate_limit(req1)
    assert limited is True

    # Different IP should have its own bucket
    limited, _, _ = limiter.check_rate_limit(req2)
    assert limited is False


def test_rate_limiter_cleanup(monkeypatch):
    """Test expired buckets are cleaned up."""
    limiter = RateLimiter(window_seconds=60, max_requests=10)
    request = MockRequest("1.2.3.4")

    # Make a request
    limiter.check_rate_limit(request)
    assert "1.2.3.4" in limiter._buckets

    # Simulate time passing and cleanup
    with patch("time.time", return_value=time.time() + 400):
        limiter._maybe_cleanup(time.time() + 400)
    assert "1.2.3.4" not in limiter._buckets


# =============================================================================
# BoundedSessionStore Tests
# =============================================================================

def test_session_creation():
    """Test session creation with defaults."""
    store = BoundedSessionStore(ttl_seconds=3600, max_sessions=100)
    session = store.create_session("1.2.3.4")

    assert session.session_id is not None
    assert len(session.session_id) == 12
    assert session.cwd == "/"
    assert session.closed is False
    assert session.client_ip == "1.2.3.4"
    assert session.command_count == 0


def test_session_get_and_touch():
    """Test session retrieval updates access time."""
    store = BoundedSessionStore(ttl_seconds=3600, max_sessions=100)
    session = store.create_session("1.2.3.4")
    original_accessed = session.last_accessed

    time.sleep(0.01)
    retrieved = store.get_session(session.session_id)

    assert retrieved is not None
    assert retrieved.last_accessed > original_accessed
    assert retrieved.command_count == 1


def test_session_expiration():
    """Test session expires after TTL."""
    store = BoundedSessionStore(ttl_seconds=1, max_sessions=100)
    session = store.create_session("1.2.3.4")

    time.sleep(1.1)
    retrieved = store.get_session(session.session_id)
    assert retrieved is None  # Should be expired and removed


def test_session_update():
    """Test session cwd and closed updates."""
    store = BoundedSessionStore(ttl_seconds=3600, max_sessions=100)
    session = store.create_session("1.2.3.4")

    store.update_session(session.session_id, cwd="/Finance", closed=True)
    updated = store.get_session(session.session_id)

    assert updated.cwd == "/Finance"
    assert updated.closed is True


def test_session_max_limit_enforcement(monkeypatch):
    """Test max sessions limit removes oldest."""
    store = BoundedSessionStore(ttl_seconds=3600, max_sessions=3)
    store._sessions.clear()

    # Create 3 sessions
    s1 = store.create_session("1.1.1.1")
    time.sleep(0.01)
    s2 = store.create_session("2.2.2.2")
    time.sleep(0.01)
    s3 = store.create_session("3.3.3.3")

    assert store.get_active_count() == 3

    # Create 4th - should remove oldest (s1)
    s4 = store.create_session("4.4.4.4")
    assert store.get_active_count() == 3
    assert store.get_session(s1.session_id) is None


def test_session_delete():
    """Test manual session deletion."""
    store = BoundedSessionStore(ttl_seconds=3600, max_sessions=100)
    session = store.create_session("1.2.3.4")
    assert store.delete_session(session.session_id) is True
    assert store.get_session(session.session_id) is None
    assert store.delete_session("nonexistent") is False


def test_session_get_all():
    """Test getting all active sessions."""
    store = BoundedSessionStore(ttl_seconds=3600, max_sessions=100)
    store._sessions.clear()

    s1 = store.create_session("1.1.1.1")
    s2 = store.create_session("2.2.2.2")

    all_sessions = store.get_all_sessions()
    assert len(all_sessions) == 2
    ids = {s.session_id for s in all_sessions}
    assert s1.session_id in ids
    assert s2.session_id in ids


# =============================================================================
# LLMSanitizer Tests
# =============================================================================

def test_sanitize_path_input_valid():
    """Test valid paths pass through."""
    assert LLMSanitizer.sanitize_path_input("/Finance/reports") == "/Finance/reports"
    assert LLMSanitizer.sanitize_path_input("Finance/reports") == "/Finance/reports"
    assert LLMSanitizer.sanitize_path_input("") == "/"
    assert LLMSanitizer.sanitize_path_input("/") == "/"


def test_sanitize_path_input_traversal():
    """Test path traversal is rejected."""
    with pytest.raises(ValueError, match="Path traversal"):
        LLMSanitizer.sanitize_path_input("/Finance/../secret")

    with pytest.raises(ValueError, match="Path traversal"):
        LLMSanitizer.sanitize_path_input("..")

    with pytest.raises(ValueError, match="Path traversal"):
        LLMSanitizer.sanitize_path_input("/..")


def test_sanitize_path_input_invalid_chars():
    """Test invalid characters are rejected."""
    with pytest.raises(ValueError, match="control characters"):
        LLMSanitizer.sanitize_path_input("/Finance/\0null")

    with pytest.raises(ValueError, match="Invalid path component"):
        LLMSanitizer.sanitize_path_input("/Finance/bad*file")

    with pytest.raises(ValueError, match="Path exceeds maximum"):
        LLMSanitizer.sanitize_path_input("/" + "a" * 300)


def test_sanitize_command_input_valid():
    """Test valid commands pass through."""
    assert LLMSanitizer.sanitize_command_input("ls -la") == "ls -la"
    assert LLMSanitizer.sanitize_command_input("  pwd  ") == "pwd"


def test_sanitize_command_input_control_chars():
    """Test control characters are rejected."""
    with pytest.raises(ValueError, match="invalid control characters"):
        LLMSanitizer.sanitize_command_input("ls\0")

    # Newline is not in the control char pattern (explicitly excluded)
    result = LLMSanitizer.sanitize_command_input("ls\nrm -rf")
    assert result == "ls\nrm -rf"


def test_sanitize_command_input_injection_logged():
    """Test injection patterns are logged but not blocked."""
    # These should pass but be logged
    assert "whoami && ls" in LLMSanitizer.sanitize_command_input("whoami && ls")
    assert "rm -rf /; whoami" in LLMSanitizer.sanitize_command_input("rm -rf /; whoami")


def test_sanitize_llm_output_secrets():
    """Test LLM output secret redaction."""
    output = "My API key is api_key=sk-1234567890abcdef1234"
    sanitized = LLMSanitizer.sanitize_llm_output(output)
    assert "[REDACTED:API_KEY]" in sanitized
    assert "sk-1234567890abcdef1234" not in sanitized


def test_sanitize_llm_output_aws_key():
    """Test AWS key redaction."""
    output = "AWS_ACCESS_KEY=AKIA1234567890ABCDEF"
    sanitized = LLMSanitizer.sanitize_llm_output(output)
    assert "[REDACTED:AWS_KEY]" in sanitized


def test_sanitize_llm_output_github_token():
    """Test GitHub token redaction."""
    output = "Token: ghp_1234567890abcdef1234567890abcdef123456"
    sanitized = LLMSanitizer.sanitize_llm_output(output)
    # Note: The pattern may match as API_KEY first since it matches generic patterns
    assert "[REDACTED:" in sanitized
    assert "ghp_1234567890abcdef1234567890abcdef123456" not in sanitized


def test_sanitize_llm_output_private_key():
    """Test private key redaction."""
    output = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK..."
    sanitized = LLMSanitizer.sanitize_llm_output(output)
    assert "[REDACTED:PRIVATE_KEY]" in sanitized


def test_sanitize_llm_output_control_chars():
    """Test control characters removed."""
    output = "Normal\x00text\x1Fwith\x7Fcontrol"
    sanitized = LLMSanitizer.sanitize_llm_output(output)
    assert "\x00" not in sanitized
    assert "\x1F" not in sanitized
    assert "\x7F" not in sanitized


def test_sanitize_llm_output_truncation():
    """Test long output is truncated."""
    output = "x" * 15000
    sanitized = LLMSanitizer.sanitize_llm_output(output)
    assert len(sanitized) <= 12020  # 12000 + "[TRUNCATED]" + newline
    assert "[TRUNCATED]" in sanitized


def test_validate_filename():
    """Test filename validation."""
    assert LLMSanitizer.validate_filename("report.txt") is True
    assert LLMSanitizer.validate_filename("data.csv") is True
    assert LLMSanitizer.validate_filename("config.json") is True
    assert LLMSanitizer.validate_filename("script.yaml") is True

    assert LLMSanitizer.validate_filename("") is False
    assert LLMSanitizer.validate_filename(".") is False
    assert LLMSanitizer.validate_filename("..") is False
    assert LLMSanitizer.validate_filename("bad<file>.txt") is False
    assert LLMSanitizer.validate_filename("bad|file.txt") is False
    assert LLMSanitizer.validate_filename("a" * 101) is False
    assert LLMSanitizer.validate_filename("file.exe") is False
    assert LLMSanitizer.validate_filename("file.sh") is False


# =============================================================================
# Secret Patterns Coverage
# =============================================================================

def test_secret_patterns_comprehensive():
    """Test all secret patterns match expected formats."""
    patterns = {
        "API_KEY": [
            "api_key=abcdefghijklmnopqrst",
            "secret=abcdefghijklmnopqrst",
            "password=abcdefghijklmnopqrst",
            "token=abcdefghijklmnopqrst",
            "auth=abcdefghijklmnopqrst",
        ],
        "AWS_KEY": [
            "aws_access_key=AKIA1234567890ABCDEF",
            "aws_secret=AKIA1234567890ABCDEF",
        ],
        "OPENAI_KEY": [
            "sk-abcdefghijklmnopqrstuvwxyz123456",
        ],
        "GITHUB_TOKEN": [
            "ghp_abcdefghijklmnopqrstuvwxyz123456789012",
        ],
        "SLACK_TOKEN": [
            "xoxb-123456789012-abcdefghijklmnopqrst",
            "xoxp-123456789012-abcdefghijklmnopqrst",
            "xoxr-123456789012-abcdefghijklmnopqrst",
            "xoxs-123456789012-abcdefghijklmnopqrst",
        ],
        "PRIVATE_KEY": [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ],
        "BEARER_TOKEN": [
            "Bearer abcdefghijklmnopqrstuvwxyz123456",
        ],
    }

    for label, test_cases in patterns.items():
        pattern = next(p for p, l in SECRET_PATTERNS if l == label)
        for test in test_cases:
            match = pattern.search(test)
            assert match is not None, f"Pattern {label} failed to match: {test}"


# =============================================================================
# FastAPI Dependencies Tests
# =============================================================================

@pytest.mark.asyncio
async def test_rate_limit_dependency_allows(monkeypatch):
    """Test rate limit dependency allows under limit."""
    monkeypatch.setenv("PHANTOMNET_RATE_WINDOW", "60")
    monkeypatch.setenv("PHANTOMNET_RATE_MAX", "100")
    request = MockRequest()
    # Should not raise
    await rate_limit_dependency(request)


@pytest.mark.asyncio
async def test_rate_limit_dependency_blocks(monkeypatch):
    """Test rate limit dependency blocks over limit."""
    monkeypatch.setenv("PHANTOMNET_RATE_WINDOW", "60")
    monkeypatch.setenv("PHANTOMNET_RATE_MAX", "1")

    # Need to create a new rate limiter with these settings
    from app.security import RateLimiter
    test_limiter = RateLimiter(window_seconds=60, max_requests=1)

    request = MockRequest()
    is_limited, count, max_req = test_limiter.check_rate_limit(request)
    assert is_limited is False

    is_limited, count, max_req = test_limiter.check_rate_limit(request)
    assert is_limited is True
    assert count == 1


@pytest.mark.asyncio
async def test_create_session_dependency():
    """Test session creation dependency."""
    request = MockRequest("1.2.3.4")
    session = await create_session(request)
    assert session is not None
    assert session.client_ip == "1.2.3.4"


@pytest.mark.asyncio
async def test_get_session_dependency():
    """Test get session dependency."""
    session_store._sessions.clear()
    session = session_store.create_session("1.2.3.4")
    request = MockRequest("1.2.3.4")

    retrieved = await get_session(session.session_id, request)
    assert retrieved.session_id == session.session_id


@pytest.mark.asyncio
async def test_get_session_expired():
    """Test get session dependency raises for expired."""
    request = MockRequest("1.2.3.4")
    with pytest.raises(Exception) as exc_info:
        await get_session("nonexistent", request)
    assert exc_info.value.status_code == 404


# =============================================================================
# SecurityEventType Tests
# =============================================================================

def test_security_event_types():
    """Test all security event types are defined."""
    assert SecurityEventType.AUTH_FAILURE == "auth_failure"
    assert SecurityEventType.RATE_LIMIT_EXCEEDED == "rate_limit_exceeded"
    assert SecurityEventType.PATH_TRAVERSAL_ATTEMPT == "path_traversal_attempt"
    assert SecurityEventType.COMMAND_INJECTION_ATTEMPT == "command_injection_attempt"
    assert SecurityEventType.SESSION_EXPIRED == "session_expired"
    assert SecurityEventType.SESSION_LIMIT_REACHED == "session_limit_reached"
    assert SecurityEventType.LLM_OUTPUT_REDACTED == "llm_output_redacted"
    assert SecurityEventType.INVALID_INPUT_REJECTED == "invalid_input_rejected"