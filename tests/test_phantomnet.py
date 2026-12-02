import asyncio
import json
import pytest
from pathlib import Path
from unittest.mock import patch
import urllib.error

from app.database import store
from app.database.store import (
    get_dir,
    get_node,
    save_dir,
    save_node,
    log_event,
    list_events,
)
from app.filesystem import virtual_fs
from app.llm import generator
from app.llm.generator import (
    _normalize_virtual_path,
    generate_directory,
    generate_file_content,
)
from app.terminal import execute
from app.main import (
    health,
    dashboard,
    events,
    run_command,
    terminal_socket,
    CommandRequest,
    REST_SESSIONS,
)


@pytest.fixture(autouse=True)
def mock_ollama_by_default(monkeypatch):
    """Ensure unit tests never depend on a running Ollama instance."""
    def safe_mock(prompt):
        if '{"files":["name.txt"]}' in prompt:
            return json.dumps({"files": ["budget.txt", "forecast.csv"]})
        if '{"content":"document text here"}' in prompt:
            return json.dumps({"content": "Synthetic unit test document content."})
        return json.dumps({"response": "ok"})

    monkeypatch.setattr(generator, "_ask_ollama", safe_mock)


# ===========================================================================
# 1. Path Normalization & Traversal Prevention Tests
# ===========================================================================

def test_path_normalization_various():
    assert _normalize_virtual_path("/Finance/./reports.txt") == "/Finance/reports.txt"
    assert _normalize_virtual_path("//Finance///reports.txt") == "/Finance/reports.txt"
    assert _normalize_virtual_path("/Finance") == "/Finance"
    assert _normalize_virtual_path("/") == "/"
    assert _normalize_virtual_path("") == "/"


def test_directory_traversal_rejection():
    with pytest.raises(ValueError, match="Path traversal is not allowed"):
        _normalize_virtual_path("/Finance/../secret.txt")

    with pytest.raises(ValueError, match="Path traversal is not allowed"):
        _normalize_virtual_path("../../etc/passwd")

    with pytest.raises(ValueError, match="Path traversal is not allowed"):
        _normalize_virtual_path("..")

    with pytest.raises(ValueError, match="Path traversal is not allowed"):
        _normalize_virtual_path("/..")

    with pytest.raises(ValueError, match="Path traversal is not allowed"):
        _normalize_virtual_path("/Finance/..\\secret")


def test_invalid_path_characters():
    with pytest.raises(ValueError):
        _normalize_virtual_path("/Finance/bad*file.txt")

    with pytest.raises(ValueError):
        _normalize_virtual_path("/Finance/bad;file.txt")

    with pytest.raises(ValueError):
        _normalize_virtual_path("/Finance/bad|file.txt")

    with pytest.raises(ValueError):
        _normalize_virtual_path("/Finance/\0nullbyte")

    with pytest.raises(ValueError):
        _normalize_virtual_path("/Finance/line\nbreak")


# ===========================================================================
# 2. File and Directory Caching Tests
# ===========================================================================

def test_directory_listing_is_cached(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    calls = []

    def fake_generate(path):
        calls.append(path)
        return ["budget.txt", "forecast.csv"]

    monkeypatch.setattr(virtual_fs, "generate_directory", fake_generate)

    first = virtual_fs.list_dir("/Finance", db_path=db_path)
    second = virtual_fs.list_dir("/Finance", db_path=db_path)

    assert first == ["budget.txt", "forecast.csv"]
    assert second == first
    assert calls == ["/Finance"]
    assert get_dir("/Finance", db_path=db_path) == first


def test_file_content_is_cached(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    calls = []

    def fake_generate(path):
        calls.append(path)
        return "Synthetic quarterly budget report."

    monkeypatch.setattr(virtual_fs, "generate_file_content", fake_generate)

    first = virtual_fs.read_file("/Finance/budget.txt", db_path=db_path)
    second = virtual_fs.read_file("/Finance/budget.txt", db_path=db_path)

    assert first == "Synthetic quarterly budget report."
    assert second == first
    assert calls == ["/Finance/budget.txt"]
    assert get_node("/Finance/budget.txt", db_path=db_path) == {
        "type": "file",
        "content": first,
    }


def test_empty_directory_is_cached(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    monkeypatch.setattr(virtual_fs, "generate_directory", lambda path: [])

    assert virtual_fs.list_dir("/Empty", db_path=db_path) == []
    monkeypatch.setattr(
        virtual_fs, "generate_directory",
        lambda path: pytest.fail("Generator should not run for cached empty directory")
    )
    assert virtual_fs.list_dir("/Empty", db_path=db_path) == []


def test_file_vs_directory_separation(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)

    # Create a file
    save_node("/Finance/notes.txt", "file", "Hello World", db_path=db_path)
    with pytest.raises(NotADirectoryError):
        virtual_fs.list_dir("/Finance/notes.txt", db_path=db_path)

    # Create a directory
    save_dir("/Engineering", ["service.json"], db_path=db_path)
    with pytest.raises(IsADirectoryError):
        virtual_fs.read_file("/Engineering", db_path=db_path)


# ===========================================================================
# 3. Simulated Terminal Commands Tests
# ===========================================================================

def test_terminal_basic_commands():
    state = {"cwd": "/", "closed": False}

    assert "Supported commands" in execute("help", state)
    assert "Supported commands" in execute("?", state)
    assert execute("pwd", state) == "/"
    assert execute("whoami", state) == "user"
    assert execute("clear", state) == "__CLEAR__"
    assert execute("exit", state) == "Session closed."
    assert state["closed"] is True


def test_terminal_cd_navigation(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    virtual_fs.seed_root(db_path=db_path)

    state = {"cwd": "/", "closed": False}

    # cd to Finance
    assert execute("cd Finance", state) == ""
    assert state["cwd"] == "/Finance"

    # cd . stays in current
    assert execute("cd .", state) == ""
    assert state["cwd"] == "/Finance"

    # cd .. returns to root
    assert execute("cd ..", state) == ""
    assert state["cwd"] == "/"

    # cd .. at root stays at root
    assert execute("cd ..", state) == ""
    assert state["cwd"] == "/"

    # cd ~ goes to root
    state["cwd"] = "/Finance"
    assert execute("cd ~", state) == ""
    assert state["cwd"] == "/"


def test_terminal_cd_into_file(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    save_node("/Finance/budget.txt", "file", "data", db_path=db_path)

    state = {"cwd": "/Finance", "closed": False}
    output = execute("cd budget.txt", state)
    assert "Not a directory" in output
    assert state["cwd"] == "/Finance"


def test_terminal_ls(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    save_dir("/Finance", ["report.txt", "expenses.csv"], db_path=db_path)
    save_node("/Finance/report.txt", "file", "Report text", db_path=db_path)

    state = {"cwd": "/Finance", "closed": False}
    output = execute("ls", state)
    assert "report.txt" in output
    assert "expenses.csv" in output

    # ls specific file
    file_output = execute("ls report.txt", state)
    assert file_output == "report.txt"


def test_terminal_cat(monkeypatch, tmp_path):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    save_node("/Finance/audit.txt", "file", "Audit Content 2026", db_path=db_path)
    save_dir("/Finance", ["audit.txt"], db_path=db_path)

    state = {"cwd": "/Finance", "closed": False}

    # cat valid file
    assert execute("cat audit.txt", state) == "Audit Content 2026"

    # cat without arguments
    assert execute("cat", state) == "usage: cat <file>"

    # cat on directory
    assert "Is a directory" in execute("cat /Finance", state)
    assert "Is a directory" in execute("cat /Finance/", state)


# ===========================================================================
# 4. Security & Unsupported Commands Tests
# ===========================================================================

def test_terminal_unsupported_commands():
    state = {"cwd": "/", "closed": False}
    # These commands are now supported (simulated)
    supported_now = ["uname -a", "id"]
    for cmd in supported_now:
        output = execute(cmd, state)
        assert "command not found" not in output, f"Command '{cmd}' should be supported now"

    unsupported = ["sudo su", "curl http://evil.com", "python"]
    for cmd in unsupported:
        output = execute(cmd, state)
        assert "command not found" in output


def test_terminal_malicious_inputs_and_injections():
    state = {"cwd": "/", "closed": False}

    # Command chaining / injection attempts - these now have simulated responses
    out1 = execute("whoami && ls", state)
    # Should either fail with command not found (for &&) or execute whoami
    assert "command not found" in out1 or "user" in out1

    out2 = execute("rm -rf /; whoami", state)
    # rm is now simulated, but /; should fail as path
    assert "No such file or directory" in out2 or "command not found" in out2

    # Directory traversal via cat
    traversal_out = execute("cat ../../etc/passwd", state)
    assert "No such file or directory" in traversal_out

    # Unmatched quote
    syntax_out = execute('cat "unclosed_string', state)
    assert "syntax error: unmatched quote" in syntax_out


# ===========================================================================
# 5. Database Event Logging Tests
# ===========================================================================

def test_database_event_logging(monkeypatch, tmp_path):
    db_path = tmp_path / "test_events.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    log_event("sess-1", "ls", "/", "Finance\nEngineering", db_path=db_path)
    log_event("sess-1", "cd Finance", "/", "", db_path=db_path)
    log_event("sess-2", "whoami", "/Finance", "user", db_path=db_path)

    events_all = list_events(limit=10, db_path=db_path)
    assert len(events_all) == 3
    assert events_all[0]["command"] == "whoami"
    assert events_all[0]["session_id"] == "sess-2"
    assert events_all[1]["command"] == "cd Finance"

    # Limit parameter
    events_limited = list_events(limit=1, db_path=db_path)
    assert len(events_limited) == 1
    assert events_limited[0]["command"] == "whoami"


# ===========================================================================
# 6. FastAPI REST Endpoints Tests
# ===========================================================================

import asyncio
from unittest.mock import MagicMock

from starlette.requests import Request
from starlette.datastructures import Headers

def test_api_health():
    res = health()
    assert res["status"] == "ok"
    assert res["service"] == "phantomnet"
    assert "configured_model" in res


def test_api_dashboard():
    res = dashboard()
    assert res.status_code == 200
    assert "PhantomNet" in res.body.decode("utf-8")


def test_api_events():
    # events is now async, need to run it
    res = asyncio.run(events(limit=50))
    assert "events" in res
    assert isinstance(res["events"], list)


def _make_mock_request(client_ip="127.0.0.1"):
    """Create a mock Request object for testing."""
    scope = {
        "type": "http",
        "client": (client_ip, 12345),
        "headers": [],
    }
    return Request(scope)


def test_api_command_execution(monkeypatch, tmp_path):
    db_path = tmp_path / "test_api.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    # REST_SESSIONS is deprecated, use session_store
    from app.security import session_store
    session_store._sessions.clear()

    payload = CommandRequest(command="whoami")
    request = _make_mock_request()
    res = asyncio.run(run_command(payload, request))
    assert res["output"] == "user"
    assert res["cwd"] == "/"
    assert res["session_id"] is not None


def test_api_session_state_persistence(monkeypatch, tmp_path):
    db_path = tmp_path / "test_api.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    from app.security import session_store
    session_store._sessions.clear()

    request = _make_mock_request()

    # First command: cd Finance (no session_id, let it create one)
    res1 = asyncio.run(run_command(CommandRequest(command="cd Finance"), request))
    assert res1["cwd"] == "/Finance"
    sess_id = res1["session_id"]
    assert sess_id is not None

    # Second command: pwd with same session_id
    res2 = asyncio.run(run_command(CommandRequest(command="pwd", session_id=sess_id), request))
    assert res2["output"] == "/Finance"
    assert res2["cwd"] == "/Finance"


# ===========================================================================
# 7. WebSocket Terminal Execution Tests
# ===========================================================================

class MockWebSocket:
    def __init__(self, incoming_messages):
        self.incoming = list(incoming_messages)
        self.sent = []
        self.accepted = False
        self.closed = False
        # Add client attribute for IP detection
        class MockClient:
            host = "127.0.0.1"
        self.client = MockClient()

    async def accept(self):
        self.accepted = True

    async def receive(self):
        if not self.incoming:
            from fastapi import WebSocketDisconnect
            raise WebSocketDisconnect()
        return {"text": json.dumps(self.incoming.pop(0))}

    async def send_json(self, data):
        self.sent.append(data)

    async def close(self):
        self.closed = True


def test_websocket_terminal_interaction(monkeypatch, tmp_path):
    db_path = tmp_path / "test_ws.db"
    monkeypatch.setattr(store, "DB_PATH", db_path)
    client_commands = [
        {"command": "whoami"},
        {"command": "pwd"},
        {"command": "cd Finance"},
        {"command": "pwd"},
        {"command": "exit"},
    ]
    ws = MockWebSocket(client_commands)
    asyncio.run(terminal_socket(ws))

    assert ws.accepted is True
    assert ws.closed is True

    # 1 welcome + 5 command responses = 6 messages sent
    assert len(ws.sent) == 6
    assert ws.sent[0]["type"] == "welcome"
    assert ws.sent[1]["output"] == "user"
    assert ws.sent[2]["output"] == "/"
    assert ws.sent[3]["cwd"] == "/Finance"
    assert ws.sent[4]["output"] == "/Finance"
    assert ws.sent[5]["output"] == "Session closed."


# ===========================================================================
# 8. LLM Generator & Fallback Tests
# ===========================================================================

def test_llm_generator_success_with_mock(monkeypatch):
    mock_reply = json.dumps({"files": ["q4_review.txt", "taxes.csv"]})
    monkeypatch.setattr(generator, "_ask_ollama", lambda prompt: mock_reply)

    files = generate_directory("/Finance")
    assert files == ["q4_review.txt", "taxes.csv"]


def test_llm_generator_timeout_fallback(monkeypatch):
    def failing_ask(prompt):
        raise urllib.error.URLError("Connection timed out")

    monkeypatch.setattr(generator, "_ask_ollama", failing_ask)

    # Should gracefully return synthetic fallback
    files = generate_directory("/Finance")
    assert len(files) > 0
    assert any("budget" in f or "payroll" in f for f in files)

    content = generate_file_content("/Finance/fy2026_budget_forecast.csv")
    assert "ASTERION SYSTEMS INTERNAL DOCUMENT" in content
    assert "INR" in content or "amount_inr" in content


def test_llm_generator_malformed_json_fallback(monkeypatch):
    monkeypatch.setattr(generator, "_ask_ollama", lambda prompt: "not valid json text")

    files = generate_directory("/Engineering")
    assert len(files) > 0
    assert any("architecture" in f or "kubernetes" in f for f in files)
