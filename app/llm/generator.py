import json
import re
import time
import urllib.request
from pathlib import Path

MODEL = "llama3.2:3b"
OLLAMA_URL = "http://localhost:11434/api/generate"
LORE_PATH = Path(__file__).resolve().parents[2] / "data" / "company" / "lore.txt"
ALLOWED_EXTENSIONS = {".txt", ".log", ".csv", ".md", ".conf", ".ini", ".json", ".yaml", ".yml"}


def _ask_ollama(prompt: str, timeout: int = 45) -> str:
    payload = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.2}
    }).encode("utf-8")
    request = urllib.request.Request(
        OLLAMA_URL, data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data["response"]


def _company_lore() -> str:
    return LORE_PATH.read_text(encoding="utf-8")


def _safe_component(name: str) -> bool:
    return (
        isinstance(name, str) and 0 < len(name) <= 100
        and name not in {".", ".."}
        and "/" not in name and "\\" not in name
        and not any(ord(c) < 32 for c in name)
    )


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
    result = json.loads(_ask_ollama(prompt))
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
    print(f"[PhantomNet] directory generation: {time.perf_counter() - started:.2f}s")
    return clean


def generate_file_content(path: str) -> str:
    """Generate fictional text content for a requested file; never writes to the host filesystem."""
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
    result = json.loads(_ask_ollama(prompt))
    content = result.get("content")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Model returned empty file content")
    return content[:12000]


def _normalize_virtual_path(path: str) -> str:
    # Reject traversal instead of silently cleaning it.
    raw_parts = path.replace("\\", "/").split("/")
    if any(part == ".." for part in raw_parts):
        raise ValueError("Path traversal is not allowed")
    parts = [p for p in raw_parts if p not in ("", ".")]
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", p) for p in parts):
        raise ValueError("Invalid virtual path")
    return "/" + "/".join(parts)
