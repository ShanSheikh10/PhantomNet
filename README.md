# PhantomNet

Generative Cyber-Deception (LLM Honeypots)

## Overview

PhantomNet is a generative cyber-deception platform that uses Large Language Models (LLMs) to deploy realistic, adaptive honeypot environments for adversary engagement and threat intelligence gathering.

## Key Objectives

- **Adaptive Deception**: Emulate believable system behaviors and services to engage adversaries dynamically.
- **Threat Intelligence**: Observe and record attacker actions, techniques, and payloads in real time.
- **Safe Containment**: Ensure simulated environments remain securely isolated to prevent lateral movement.

## Architecture & Modules

- **LLM Engine (`app/llm`)**: Powers dynamic, context-aware command responses and adaptive deception narratives.
- **Virtual Filesystem (`app/filesystem`)**: Emulates realistic directory hierarchies, honeyfiles, and simulated file tampering.
- **Telemetry & Monitoring (`app/telemetry`)**: Captures terminal sessions, keystrokes, and interaction logs with MITRE ATT&CK mapping.
- **Security & Containment (`app/security`)**: Sandboxing layers, API authentication, rate limiting, session management, and LLM guardrails.
- **Analysis Dashboard (`dashboard`)**: Real-time visualization of attacker activity, sessions, threat tags, and captured telemetry.

## Quick Start

### Prerequisites

- Python 3.12+
- Ollama (for LLM content generation) - `ollama pull llama3.2:3b`
- Linux/WSL2 for FUSE filesystem support (optional)

### Installation

```bash
# Clone and setup
git clone <repo>
cd PhantomNet

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows

# Install core dependencies
pip install -r requirements.txt

# (Optional) Install extended dependencies
pip install -r requirements-phantomnet.txt
```

### Running the Honeypot Server

```bash
# Start Ollama (in separate terminal)
ollama serve

# Pull model if not already available
ollama pull llama3.2:3b

# Start PhantomNet API server
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Accessing the Dashboard

Open http://localhost:8000 in your browser for the analyst console with:
- Interactive honeypot terminal (WebSocket)
- Captured session events & telemetry
- Threat intelligence summary

### Running Tests

```bash
# All tests
pytest -v

# Specific test modules
pytest tests/test_fuse.py -v
pytest tests/test_phantomnet.py -v
pytest tests/test_consistency.py -v
```

---

## FUSE Filesystem Mount (Linux/WSL2)

PhantomNet includes a read-only FUSE filesystem adapter that exposes the virtual filesystem as a mountable directory.

### Prerequisites

```bash
# Ubuntu/Debian/WSL2
sudo apt-get update && sudo apt-get install -y fuse3 libfuse3-dev

# Verify FUSE works
fusermount3 -V
```

### Mounting

```bash
# Create mount point
mkdir -p /tmp/phantomnet-mount

# Mount the virtual filesystem
python -m app.filesystem.fuse_adapter /tmp/phantomnet-mount

# In another terminal, explore
ls -la /tmp/phantomnet-mount/
ls -la /tmp/phantomnet-mount/Finance
cat /tmp/phantomnet-mount/Finance/q4_budget.txt
```

### Verification Tests

```bash
# Read operations (should work)
ls -la /tmp/phantomnet-mount/
cat /tmp/phantomnet-mount/Finance/q4_budget.txt
cat /tmp/phantomnet-mount/Finance/q4_budget.txt  # Verify consistency

# Write operations (must fail with EROFS)
touch /tmp/phantomnet-mount/test.txt          # Should fail
mkdir /tmp/phantomnet-mount/newdir            # Should fail
echo "test" > /tmp/phantomnet-mount/file.txt  # Should fail
rm /tmp/phantomnet-mount/Finance/q4_budget.txt # Should fail

# Traversal blocking (must fail)
cat /tmp/phantomnet-mount/../../etc/passwd    # Should fail
```

### Unmounting

```bash
fusermount3 -u /tmp/phantomnet-mount
```

### FUSE Mount Options

```bash
# Run in background
python -m app.filesystem.fuse_adapter /tmp/phantomnet-mount --background

# Custom database path
python -m app.filesystem.fuse_adapter /tmp/phantomnet-mount --db-path /path/to/custom.db
```

---

## Docker Deployment

### Using Docker Compose (Recommended)

```bash
# Start all services (PhantomNet + Ollama)
docker-compose up -d

# View logs
docker-compose logs -f phantomnet

# Stop services
docker-compose down
```

### Using Docker Directly

```bash
# Build image
docker build -t phantomnet .

# Run with host Ollama (Linux)
docker run -d \
  --name phantomnet \
  -p 8000:8000 \
  -e PHANTOMNET_OLLAMA_URL=http://host.docker.internal:11434/api/generate \
  -v phantomnet-data:/app/data \
  -v phantomnet-logs:/app/logs \
  phantomnet

# Run with FUSE support (requires privileged)
docker run -d \
  --name phantomnet \
  -p 8000:8000 \
  --device /dev/fuse \
  --cap-add SYS_ADMIN \
  --security-opt apparmor:unconfined \
  -e PHANTOMNET_OLLAMA_URL=http://host.docker.internal:11434/api/generate \
  phantomnet
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PHANTOMNET_OLLAMA_URL` | `http://localhost:11434/api/generate` | Ollama API endpoint |
| `PHANTOMNET_MODEL` | `llama3.2:3b` | LLM model to use |
| `PHANTOMNET_OLLAMA_TIMEOUT` | `15` | Request timeout (seconds) |
| `PHANTOMNET_API_KEY` | *(empty)* | API key for `/api/events` and `/api/command` (empty = lab mode) |
| `PHANTOMNET_RATE_WINDOW` | `60` | Rate limit window (seconds) |
| `PHANTOMNET_RATE_MAX` | `30` | Max requests per window |
| `PHANTOMNET_SESSION_TTL` | `3600` | Session TTL (seconds) |
| `PHANTOMNET_MAX_SESSIONS` | `500` | Maximum concurrent sessions |
| `PHANTOMNET_DB_PATH` | `./data/phantomnet.db` | SQLite database path |

---

## Security Model

### API Authentication

- **Lab Mode** (default): No API key required - set `PHANTOMNET_API_KEY` to enable
- **Production**: Set `PHANTOMNET_API_KEY=your-secret-key` and use `X-API-Key` header

```bash
# With API key
curl -H "X-API-Key: your-secret-key" http://localhost:8000/api/events
```

### Rate Limiting

Sliding window rate limiter per client IP:
- Default: 30 requests per 60 seconds
- Applies to `/api/command` and `/ws/terminal`
- Returns 429 with `Retry-After` header when exceeded

### Session Management

- Bounded session store with TTL expiration (default 1 hour)
- Maximum concurrent sessions (default 500)
- Automatic cleanup of expired sessions
- Session state: `cwd`, `closed`, `command_count`, `client_ip`

### LLM Guardrails

**Input Sanitization:**
- Path traversal detection (`..`, null bytes, control chars)
- Command injection pattern detection
- Length limits (path: 200, command: 500 chars)

**Output Sanitization:**
- Secret redaction (API keys, tokens, passwords, private keys)
- Control character removal
- Filename validation
- Output truncation (12KB max)

### Containment Guarantees

- **No host OS execution**: All commands simulated in Python
- **Read-only FUSE**: All mutation operations return `EROFS`
- **Path validation**: All virtual paths normalized and validated
- **Session isolation**: Each session has independent overlay for tampering
- **Database isolation**: SQLite with parameterized queries only

---

## Simulated Shell Commands

### Core Navigation
- `ls [path]` - List directory contents
- `cd [path]` - Change directory
- `pwd` - Print working directory
- `cat <file>` - Display file content

### System Information
- `whoami` - Current user
- `id` - User/group IDs
- `uname [-a]` - System information
- `hostname` - System hostname
- `env` - Environment variables
- `ps` - Process list

### File Operations (Simulated - Session Overlay)
- `touch <file>` - Create empty file
- `mkdir <dir>` - Create directory
- `rm <file>` - Remove file
- `echo "text" > file` - Write to file (redirection)
- `find <path>` - Find files
- `grep <pattern> <file>` - Search in files
- `head <file>` - First 10 lines
- `tail <file>` - Last 10 lines

### Session
- `history` - Command history
- `clear` - Clear screen
- `exit` - Close session

### Unsupported (Return "command not found")
- `sudo`, `su`, `ssh`, `scp`, `curl`, `wget`, `nc`, `nmap`, `python`, `perl`, etc.

---

## Telemetry & Threat Intelligence

### MITRE ATT&CK Mapping

Commands are automatically classified with MITRE ATT&CK techniques:

| Category | Techniques | Example Commands |
|----------|------------|------------------|
| Discovery | T1083, T1082, T1057, T1033 | `ls`, `find`, `cat`, `whoami`, `id`, `uname`, `ps` |
| Execution | T1059, T1059.004, T1105 | `bash`, `sh`, `python`, `wget`, `curl` |
| Credential Access | T1003, T1078 | `sudo`, `su`, `passwd` |
| Defense Evasion | T1070, T1036 | `clear`, `rm`, `touch` |
| Collection | T1005, T1119 | `cat`, `grep`, `head`, `tail` |
| Exploit/Unsupported | T1190, T1068 | Injection attempts, `nmap`, `ssh` |

### Threat Scoring

Each session receives a threat score based on:
- Command categories executed (weighted by severity)
- Blocked attempts (injection, traversal)
- Unique MITRE techniques observed
- Score ranges: Minimal (0-10), Low (10-50), Medium (50-100), High (100-200), Critical (200+)

### API Endpoints

```bash
# Health check
GET /api/health

# Captured events (requires API key if configured)
GET /api/events?limit=100

# Execute command (rate limited)
POST /api/command
{"command": "ls", "session_id": "optional"}

# WebSocket terminal
WS /ws/terminal

# Telemetry summary (requires API key if configured)
GET /api/telemetry/summary
```

### Telemetry Summary Response

```json
{
  "active_sessions": 5,
  "total_sessions": 127,
  "total_commands": 3421,
  "total_blocked_attempts": 23,
  "top_commands": [{"command": "ls", "count": 1200}, ...],
  "threat_breakdown": {
    "Discovery": {"count": 2100, "display": "🔍 Discovery"},
    "Execution": {"count": 450, "display": "⚡ Execution"},
    ...
  },
  "top_threat_sessions": [...],
  "recent_events": [...]
}
```

---

## Virtual Filesystem

### Structure

```
/                          # Root
├── Finance/               # Financial documents
│   ├── fy2026_budget_forecast.csv
│   ├── payroll_summary_q3.txt
│   └── ...
├── Engineering/           # Engineering documents
├── HR/                    # HR documents
├── Security/              # Security documents
└── Operations/            # Operations documents
```

### Content Generation

- **LLM-powered**: Dynamic content via Ollama (llama3.2:3b)
- **Fallback**: Deterministic synthetic content when LLM unavailable
- **Caching**: SQLite-backed caching for consistency
- **Consistency**: Repeated reads return identical content

### Session Overlay (Simulated Tampering)

Each session maintains an in-memory overlay for:
- Virtual file writes (`touch`, `echo >`, `mkdir`)
- Virtual file reads (overlay takes precedence)
- Virtual deletions (`rm`)
- All overlay activity logged as high-priority telemetry

---

## Development

### Project Structure

```
PhantomNet/
├── app/
│   ├── __init__.py
│   ├── main.py              # FastAPI application
│   ├── terminal.py          # Simulated shell
│   ├── database/
│   │   └── store.py         # SQLite persistence
│   ├── filesystem/
│   │   ├── __init__.py
│   │   ├── virtual_fs.py    # Virtual filesystem logic
│   │   └── fuse_adapter.py  # FUSE mount adapter
│   ├── llm/
│   │   └── generator.py     # LLM content generation
│   ├── security/
│   │   └── __init__.py      # Security module
│   └── telemetry/
│       └── __init__.py      # Telemetry engine
├── dashboard/
│   └── index.html           # Analyst console
├── data/
│   └── company/
│       └── lore.txt         # Company lore for LLM
├── tests/
│   ├── test_fuse.py         # FUSE adapter tests
│   ├── test_phantomnet.py   # Core functionality tests
│   └── test_consistency.py  # Consistency tests
├── Dockerfile
├── docker-compose.yaml
├── requirements.txt
├── requirements-phantomnet.txt
└── README.md
```

### Adding New Simulated Commands

1. Add command to `SUPPORTED_COMMANDS` in `app/terminal.py`
2. Implement handler in `execute()` function
3. Add MITRE ATT&CK mapping in `app/telemetry/__init__.py`:
   - Add to `COMMAND_TECHNIQUES` dict
   - Ensure technique IDs exist in `MITRE_TECHNIQUES`

### Extending LLM Prompts

Modify prompts in `app/llm/generator.py`:
- `generate_directory()` - directory listing prompts
- `generate_file_content()` - file content prompts
- `_company_lore()` - company context

---

## Troubleshooting

### FUSE Mount Fails

```bash
# Check FUSE module loaded
lsmod | grep fuse

# Check permissions
ls -la /dev/fuse

# Run with debug
python -m app.filesystem.fuse_adapter /tmp/phantomnet-mount -f -d
```

### Ollama Connection Issues

```bash
# Verify Ollama running
curl http://localhost:11434/api/tags

# Check model available
ollama list

# Test generation
curl -X POST http://localhost:11434/api/generate \
  -d '{"model":"llama3.2:3b","prompt":"test","stream":false}'
```

### API Returns 401/403

- Check `PHANTOMNET_API_KEY` environment variable
- Ensure `X-API-Key` header matches exactly
- For lab mode, ensure `PHANTOMNET_API_KEY` is unset or empty

### Rate Limited (429)

- Default: 30 req/60s per IP
- Adjust `PHANTOMNET_RATE_MAX` and `PHANTOMNET_RATE_WINDOW`
- Check `Retry-After` header

---

## License

Internal use only - Asterion Systems simulated honeypot artifact.

---

## Contributing

This is a simulated cybersecurity research project. All data, credentials, and scenarios are entirely fictional.