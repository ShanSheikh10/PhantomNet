# PhantomNet

## Generative Cyber-Deception (LLM Honeypots)

PhantomNet is a research prototype for exploring LLM-assisted cyber-deception
inside a controlled lab. It combines an in-memory filesystem honeypot,
allowlisted model-request routing, synthetic network-event detection, safety
checks, and audit logging.

> **Safety status:** The production lab is disabled by default. Network
> detection processes supplied synthetic events only; it does not perform live
> network scanning or packet capture. Model-generated text is untrusted and
> is never executed as code.

## Project Status

Implemented and covered by automated tests:

- Configuration loading and safety-policy enforcement.
- Audit logging for security-relevant workflow events.
- In-memory virtual filesystem deception.
- Local LLM provider integration through Ollama.
- Allowlisted filesystem operations: `list_directory` and `read_file`.
- Validation and deterministic detection of synthetic network events.
- Network detection alerts and summary audit records.
- Deterministic behavioral analysis of normalized security events, including
  skill, intent, and confidence estimates.
- Local FastAPI security-operations dashboard with synthetic safety-denial
  and behavioral-analysis demonstrations.
- Optional read-only FUSE adapter with validated, cached synthetic decoy files.
- Dynamic SQL honeypot with constrained, validated synthetic query results.
- Session-isolated context retention with TTL cleanup and bounded storage.
- Audit-failure handling and regression tests across deception components.
- End-to-end tests for authorization, disabled-lab behavior, and rejection of
  unsupported model operations.

**Validation checkpoint:** 264 automated tests passed in the latest
recorded full-suite run following the FUSE integration. This is the
latest known validation result; re-run `pytest -q` after subsequent changes.

This is an evolving research prototype, not a production-ready security
product.

## Architecture

### Synthetic Network-Event Detection

    Supplied synthetic events
            |
            v
    Event normalizer
            |
            v
    Deterministic detector
            |
            v
    Network monitor
            |
            v
    Alert and summary audit records

### Dynamic SQL Honeypot

    SQL request
        |
        v
    Query validation and safety checks
        |
        v
    Constrained local LLM generation
        |
        v
    Synthetic row validation and result limits
        |
        v
    Simulated SQL result and audit events

The SQL honeypot generates bounded synthetic results; it is not a connection to
a real production database.

### Session Context Retention

Context is stored in an ephemeral ChromaDB collection with session-isolated
retrieval, a configurable time-to-live, and bounded entry and content sizes.
The current implementation uses deterministic local feature-hash embeddings.
It is intended for controlled demonstrations, not durable production memory.

### LLM-Assisted Deception Workflow

    Deception request
            |
            v
    Configuration and safety guard
            |
            v
    Local LLM provider (Ollama)
            |
            v
    Untrusted model response
            |
            v
    Allowlisted tool router
            |
            v
    In-memory virtual filesystem
            |
            v
    Simulated result and audit events

## Technology

- Python 3.12 or newer
- pytest for automated testing
- Ollama for optional local model inference
- ChromaDB as an optional dependency for context retention (`.[context]`)
- TOML for configuration
- JSON Lines for audit records

The project declares no mandatory third-party runtime dependencies.
Optional features are installed through extras:

- `.[test]` — automated tests.
- `.[dashboard]` — FastAPI dashboard API and Uvicorn.
- `.[context]` — ChromaDB context retention.
- `.[fuse]` — optional FUSE adapter dependency.

Install the test extra to run the test suite.

## Repository Layout

    config/
      lab.toml
    phantomnet/
      core/
      deception/
      network/
      api/
      context/
    tests/
    README.md
    pyproject.toml

## Setup

Activate the existing virtual environment:

    source .venv/bin/activate

Install the project and its test dependencies:

    python -m pip install -e ".[test]"

Install optional dependencies as needed:

    python -m pip install -e ".[dashboard]"
    python -m pip install -e ".[context]"
    python -m pip install -e ".[fuse]"

Start the local dashboard API (after installing `.[dashboard]`):

    uvicorn phantomnet.api.dashboard:app --host 127.0.0.1 --port 8000

Run all tests:

    pytest -q

## Docker Deployment (Backend)

PhantomNet supports optional Docker deployment for its FastAPI backend. The existing native WSL development workflow remains available.

### Prerequisites

- Docker Desktop installed and running.
- WSL integration enabled for Ubuntu.
- Docker Compose available through the Docker CLI.

### Build and Start

From the project root:

    docker compose build
    docker compose up -d

Check the container status:

    docker compose ps

### Verify the Backend

Check the API status:

    curl -sS http://127.0.0.1:8000/api/status

The backend is published on `127.0.0.1:8000` for local access.

### Ollama Integration

The container is configured to connect to a host Ollama service through:

    http://host.docker.internal:11434

Ollama remains separately installed and managed on the host. Start Ollama and ensure the required model is available before using LLM-assisted inference through Docker.

The Docker-specific URL is configured through `PHANTOMNET_OLLAMA_BASE_URL`. The native WSL workflow retains its default Ollama URL.

### Audit Log Persistence

The Compose configuration bind-mounts the host `data/` directory to `/app/data` inside the container. Audit records remain available in the project directory.

### Container Management

View backend logs:

    docker compose logs --tail=50

Stop the backend:

    docker compose down

### Deployment Scope

This Docker deployment packages the FastAPI backend only. The frontend remains independently runnable using the existing dashboard setup.

The standard container deployment does not include the optional FUSE mount. ChromaDB continues to use ephemeral in-memory storage.

## Safety Configuration

The production configuration is `config/lab.toml`.

Its default settings include:

- `lab.enabled = false`
- Allowed actions: `observe`, `simulate`, and `log`
- `require_configured_target = true`
- Audit logging enabled

Keep the production lab disabled during development. Tests that exercise
enabled behavior must use isolated test configurations and must not enable
the production lab.

## Safe Test Demonstrations

Run the complete suite:

    pytest -q

Run synthetic network-event tests:

    pytest -q tests/test_network_event_normalizer.py tests/test_network_detector.py tests/test_network_monitor.py

Run deception workflow and routing tests:

    pytest -q tests/test_deception_workflow.py tests/test_tool_router.py tests/test_deception_service.py tests/test_filesystem_honeypot.py

These tests validate local, simulated behavior; they do not require live
network scanning or packet capture.

## Audit Logging

Audit records are configured to use:

    data/logs/audit.jsonl

Review audit-event contents before adding sensitive data. Prompts and
model-generated content should not be logged unless there is a documented
need and appropriate safeguards.

## Current Limitations

- The filesystem deception backend is in-memory. An optional, read-only
  FUSE adapter is implemented; persistent filesystem storage is not provided.
- Network detection uses supplied synthetic events, not live traffic.
- Host-level `iptables`/eBPF routing into a generative sandbox is not implemented.
- A registered command-line interface is not implemented. The FastAPI
  dashboard API is implemented for local monitoring and demonstrations;
  it is not a production or autonomous security service.
- Real model inference requires a compatible local Ollama service and model.
- Test results establish only the behaviors covered by the current tests.

- Docker support currently covers the FastAPI backend only; the frontend remains separately deployed.
- The standard Docker deployment does not provide FUSE mounting or persistent ChromaDB context storage.
- Ollama inference inside Docker depends on a separately running and reachable host Ollama service and an available model.

## Development Workflow

After making a change:

1. Run the relevant targeted tests.
2. Run the full suite with `pytest -q`.
3. Check whitespace with `git diff --check`.
4. Review the changes with `git diff`.
5. Commit and push the validated changes.

## Goal

Explore controlled, auditable LLM-assisted cyber-deception with explicit
safety boundaries, deterministic tool authorization, synthetic event analysis,
and reproducible tests.

## Performance Benchmark — November 8, 2026

PhantomNet's dynamic SQL honeypot was benchmarked using the local
Ollama model `qwen2.5:1.5b`.

**Test configuration**
- Model: Qwen 2.5 1.5B
- Inference provider: Ollama (local)
- SQL mode: Dynamic synthetic row generation enabled
- Query: `SELECT hostname FROM systems`
- Execution: Two consecutive requests against the same table
- Environment: Isolated temporary lab configuration; the production
  lab configuration remained disabled.

**Results**

| Measurement | Latency | Result |
|---|---:|---|
| Cold request (LLM generation) | 46.738 seconds | Successful |
| Warm request (cache hit) | Approximately 0.001 seconds | Successful |
| Generated rows | 3 | Validated |

**Technical observations**
- The cold request generated fictional SQL records through the local LLM.
- Generated JSON was validated against the expected table schema before
  being returned.
- The second request reused validated synthetic rows from the in-memory
  cache.
- Both requests completed successfully and produced audit events.
- Seven audit events were recorded across the two requests.

**Performance considerations**

Cold dynamic generation remains computationally expensive on CPU-based
local inference. Warm cache retrieval substantially reduces repeated-request
latency. The measured cache-hit latency should not be interpreted as LLM
inference latency.

The benchmark demonstrates the effectiveness of generated-row caching,
structured-output validation, and audit integration. These are experimental
measurements, not production performance guarantees.

**Benchmark limitation:** Results are specific to the test environment and
model configuration. The sub-500 ms target was achieved for the measured
warm cache lookup, not for cold LLM generation.
