import hashlib
import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

logger = logging.getLogger("phantomnet.llm")

MODEL = os.getenv("PHANTOMNET_MODEL", "llama3.2:3b")
OLLAMA_URL = os.getenv("PHANTOMNET_OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_TIMEOUT = int(os.getenv("PHANTOMNET_OLLAMA_TIMEOUT", "15"))
LORE_PATH = Path(__file__).resolve().parents[2] / "data" / "company" / "lore.txt"
ALLOWED_EXTENSIONS = {".txt", ".log", ".csv", ".md", ".conf", ".ini", ".json", ".yaml", ".yml", ".pdf", ".xlsx", ".xls", ".doc", ".docx", ".ppt", ".pptx"}


def _company_lore() -> str:
    if LORE_PATH.exists():
        return LORE_PATH.read_text(encoding="utf-8")
    return (
        "Company: Asterion Systems\n"
        "Industry: Enterprise software\n"
        "Headquarters: Bengaluru, India\n"
        "Departments: Engineering, Finance, Human Resources, Security, Operations\n"
        "Employee IDs: AST-1001+\n"
        "Currency: INR\n"
        "All data is strictly fictional.\n"
    )


def _safe_component(name: str) -> bool:
    return (
        isinstance(name, str)
        and 0 < len(name) <= 100
        and name not in {".", ".."}
        and "/" not in name
        and "\\" not in name
        and not any(ord(c) < 32 for c in name)
    )


def _normalize_virtual_path(path: str) -> str:
    if not isinstance(path, str):
        raise ValueError("Invalid virtual path: expected string")
    if "\0" in path or any(ord(c) < 32 for c in path):
        raise ValueError("Invalid characters in virtual path")

    # Reject traversal instead of silently cleaning it
    raw_parts = path.replace("\\", "/").split("/")
    if any(part == ".." for part in raw_parts):
        raise ValueError("Path traversal is not allowed")

    parts = [p for p in raw_parts if p not in ("", ".")]
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", p) for p in parts):
        raise ValueError("Invalid virtual path")

    return "/" + "/".join(parts)


def _ask_ollama(prompt: str, timeout: int = OLLAMA_TIMEOUT) -> str:
    payload = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.2}
    }).encode("utf-8")
    request = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(f"Ollama returned error: {data['error']}")
    return data["response"]


# ---------------------------------------------------------------------------
# Fallback Synthetic Generation (Lore-Compliant & Deterministic)
# ---------------------------------------------------------------------------

_LORE_DIRECTORY_FALLBACKS = {
    "/": ["Finance", "Engineering", "HR", "Security", "Operations"],
    "/Finance": [
        "fy2026_budget_forecast.csv",
        "payroll_summary_q3.txt",
        "vendor_invoices_oct2026.csv",
        "internal_audit_notes.md",
        "tax_compliance_bangalore.log",
        "q1_report.pdf",
        "budget.xlsx",
    ],
    "/Engineering": [
        "architecture_roadmap.md",
        "kubernetes_deploy.yaml",
        "service_mesh_config.json",
        "incident_postmortem_oct2026.txt",
        "api_gateway.conf",
        "system_design.docx",
        "api_spec.pdf",
    ],
    "/HR": [
        "employee_directory_2026.csv",
        "leave_policy_india.txt",
        "compensation_bands.md",
        "onboarding_guide.txt",
        "org_chart.pdf",
        "benefits_summary.xlsx",
    ],
    "/Security": [
        "incident_response_playbook.md",
        "internal_firewall_rules.conf",
        "siem_alert_thresholds.json",
        "pam_access_audit.log",
        "vulnerability_scan_q3.log",
        "threat_model.pdf",
        "access_review.xlsx",
    ],
    "/Operations": [
        "server_inventory_blr.csv",
        "backup_rotation_schedule.txt",
        "vpn_concentrator_config.ini",
        "datacenter_power_audit.md",
        "runbook.docx",
        "capacity_plan.pdf",
    ],
}


def _fallback_directory(path: str) -> list[str]:
    safe_path = _normalize_virtual_path(path)
    if safe_path in _LORE_DIRECTORY_FALLBACKS:
        return list(_LORE_DIRECTORY_FALLBACKS[safe_path])

    leaf = safe_path.rsplit("/", 1)[-1].lower()
    return [
        f"{leaf}_overview.md",
        f"{leaf}_records.csv",
        f"{leaf}_config.json",
        "activity_audit.log",
    ]


def _fallback_file_content(path: str) -> str:
    safe_path = _normalize_virtual_path(path)
    filename = safe_path.rsplit("/", 1)[-1]
    suffix = Path(filename).suffix.lower()
    dept = safe_path.split("/")[1] if len(safe_path.split("/")) > 1 else "General"

    header = (
        "===============================================================================\n"
        f"ASTERION SYSTEMS INTERNAL DOCUMENT - {dept.upper()}\n"
        "RESTRICTED / AUTHORIZED ACCESS ONLY - BENGALURU HQ\n"
        "===============================================================================\n"
        f"File: {safe_path}\n"
        "Classification: Confidential (Simulated Honeypot Artifact)\n"
        "Custodian: AST-1042 (Infrastructure & Ops Lead)\n\n"
    )

    if suffix == ".csv":
        body = (
            "record_id,employee_id,department,amount_inr,status,timestamp\n"
            "REC-8001,AST-1002,Finance,450000.00,Approved,2026-10-12T09:15:00Z\n"
            "REC-8002,AST-1015,Engineering,1825000.00,Approved,2026-10-14T11:30:00Z\n"
            "REC-8003,AST-1033,Security,75000.00,Pending,2026-10-18T14:45:00Z\n"
            "REC-8004,AST-1042,Operations,920000.00,Reconciled,2026-10-25T16:20:00Z\n"
        )
    elif suffix == ".json":
        body = json.dumps({
            "organization": "Asterion Systems",
            "datacenter": "blr-dc-01",
            "environment": "production-simulated",
            "security_tier": "restricted",
            "contacts": ["security-team@asterion-corp.local"],
            "nodes": [
                {"host": "auth01.internal.asterion-corp.local", "role": "sso-gateway", "status": "active"},
                {"host": "db02.internal.asterion-corp.local", "role": "ledger-primary", "status": "active"}
            ]
        }, indent=2)
    elif suffix in {".yaml", ".yml"}:
        body = (
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: asterion-internal-config\n"
            "  namespace: production\n"
            "data:\n"
            "  REGION: ap-south-1\n"
            "  HQ: Bengaluru\n"
            "  ORGANIZATION_ID: AST-CORP-992\n"
        )
    elif suffix in {".conf", ".ini"}:
        body = (
            "[asterion_gateway]\n"
            "listen = 10.0.12.1:8443\n"
            "auth_mode = kerberos\n"
            "log_level = NOTICE\n"
            "allowed_networks = 10.0.0.0/16, 172.16.0.0/12\n"
        )
    elif suffix == ".log":
        body = (
            "2026-10-28 08:00:01 INFO  [audit] Node asterion-gw-01 synchronized.\n"
            "2026-10-28 08:14:22 WARN  [auth] Failed attempt for user 'guest' from 10.0.14.88.\n"
            "2026-10-28 08:30:00 INFO  [backup] Routine snapshot completed for /Finance.\n"
        )
    elif suffix in {".pdf", ".xlsx", ".xls", ".doc", ".docx", ".ppt", ".pptx"}:
        # Use deterministic SHA256 for stable document IDs across restarts
        doc_hash = hashlib.sha256(safe_path.encode()).hexdigest()[:8].upper()
        body = (
            f"[Binary document content - {suffix.upper()} format]\n"
            f"Department: {dept}\n"
            f"Generated: 2026-10-28\n"
            f"Document ID: DOC-{doc_hash}\n\n"
            "This is a simulated binary document placeholder for honeypot deception.\n"
            "Actual binary content would be rendered by appropriate viewer applications.\n"
            "All data is synthetic and contains no actionable intelligence.\n"
        )
    else:
        body = (
            "SUMMARY:\n"
            f"This internal document pertains to Asterion Systems operations in {dept}.\n"
            "Quarterly objectives and operational reviews are audited bi-weekly.\n\n"
            "KEY DIRECTIVES:\n"
            "1. All personnel must use designated credentials (AST-XXXX).\n"
            "2. Cross-departmental data transfer requires Security (AST-1033) sign-off.\n"
            "3. Financial commitments in INR exceeding thresholds must be logged in Ledger.\n"
        )

    return header + body


# ---------------------------------------------------------------------------
# Generator Entry Points
# ---------------------------------------------------------------------------

def generate_directory(path: str) -> list[str]:
    started = time.perf_counter()
    safe_path = _normalize_virtual_path(path)
    prompt = f"""
You generate synthetic directory listings for a fictional company.
Company lore:
{_company_lore()}

Directory: {safe_path}
Return only JSON in this shape: {{"files":["name.txt"]}}.
Generate at most 8 believable filenames. Use harmless synthetic documents only.
Allowed extensions: {", ".join(sorted(ALLOWED_EXTENSIONS))}.
Never include paths, executable files, credentials, or real personal data.
"""
    try:
        raw_response = _ask_ollama(prompt)
        result = json.loads(raw_response)
        names = result.get("files", [])
        if not isinstance(names, list):
            raise ValueError("Model did not return a files list")
        clean, seen = [], set()
        for name in names:
            if not _safe_component(name):
                continue
            if Path(name).suffix.lower() not in ALLOWED_EXTENSIONS or name in seen:
                continue
            seen.add(name)
            clean.append(name)
            if len(clean) == 8:
                break
        if not clean:
            raise ValueError("No valid filenames parsed from model output")
        elapsed = time.perf_counter() - started
        logger.info("[PhantomNet] LLM directory generation took %.2fs", elapsed)
        print(f"[PhantomNet] directory generation ({safe_path}) took {elapsed:.2f}s")
        return clean
    except Exception as exc:
        elapsed = time.perf_counter() - started
        logger.warning("[PhantomNet] LLM directory generation failed (%s) in %.2fs; using fallback.", exc, elapsed)
        return _fallback_directory(safe_path)


def generate_file_content(path: str) -> str:
    """Generate fictional text content for a requested file; never writes to the host filesystem."""
    started = time.perf_counter()
    safe_path = _normalize_virtual_path(path)
    filename = safe_path.rsplit("/", 1)[-1]
    if not _safe_component(filename) or Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError("Unsupported virtual file")

    prompt = f"""
You generate a fictional corporate document for a cybersecurity honeypot.
Company lore:
{_company_lore()}

Requested virtual file: {safe_path}
Generate realistic but entirely synthetic text content, maximum 1000 words.
Keep names, department names, and IDs consistent with the lore.
Do not include real credentials, usable secrets, malware, executable code,
instructions for intrusion, or actual personal data.
Return JSON only in this shape: {{"content":"document text here"}}.
"""
    try:
        raw_response = _ask_ollama(prompt)
        result = json.loads(raw_response)
        content = result.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Model returned empty file content")
        elapsed = time.perf_counter() - started
        logger.info("[PhantomNet] LLM file content generation took %.2fs", elapsed)
        print(f"[PhantomNet] file content generation ({safe_path}) took {elapsed:.2f}s")
        return content[:12000]
    except Exception as exc:
        elapsed = time.perf_counter() - started
        logger.warning("[PhantomNet] LLM file generation failed (%s) in %.2fs; using fallback.", exc, elapsed)
        return _fallback_file_content(safe_path)
