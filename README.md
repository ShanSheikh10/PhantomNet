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
- **Telemetry & Monitoring (`app/telemetry`)**: Captures terminal sessions, keystrokes, and interaction logs.
- **Security & Containment (`app/security`)**: Sandboxing layers and input validation to keep host environments isolated.
- **Analysis Dashboard (`dashboard`)**: Real-time visualization of attacker activity, sessions, and captured telemetry.

## Getting Started

1. Set up a Python virtual environment:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate   # Windows
   # source .venv/bin/activate # Linux/macOS
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the application or test suite:
   ```bash
   pytest
   ```

<!-- PhantomNet Documentation -->
<!-- Dummy comment for workflow testing -->
