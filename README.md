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
- End-to-end tests for authorization, disabled-lab behavior, and rejection of
  unsupported model operations.

**Validation checkpoint:** 122 automated tests passed at the last recorded
checkpoint. Run the test suite again to verify the current state.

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
- TOML for configuration
- JSON Lines for audit records

The project declares no mandatory third-party runtime dependencies.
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

Run all tests:

    pytest -q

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

- The deceptive filesystem is in-memory; a FUSE-mounted filesystem is not
  implemented.
- Network detection uses supplied synthetic events, not live traffic.
- A registered command-line interface and continuously running API service
  are not currently implemented.
- Real model inference requires a compatible local Ollama service and model.
- Test results establish only the behaviors covered by the current tests.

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
