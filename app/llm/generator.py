
import json
import re
import time
import urllib.request
from pathlib import Path

MODEL = "llama3.2:3b"
LORE_PATH = Path(__file__).resolve().parents[2] / "data" / "company" / "lore.txt"
ALLOWED_EXTENSIONS = {".txt", ".pdf", ".docx", ".xlsx", ".csv"}


def generate_directory(path: str) -> list[str]:
    start_time = time.perf_counter()

    # Sanitize path: allow only letters, digits, /, _, -, . and limit to 100 chars
    sanitized_path = re.sub(r"[^a-zA-Z0-9/_\-.]", "", path)[:100]

    lore = LORE_PATH.read_text(encoding="utf-8")

    prompt = f"""
You generate synthetic directory listings for a fake company.

Company context:
{lore}

Requested directory: {sanitized_path}

Return ONLY a JSON object in the format: {{"files": [...]}}.
Use harmless fictional document names.
Do not include absolute paths, traversal sequences,
executables, or real credentials.
Return at most 8 filenames.
"""

    payload = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.2}
    }).encode("utf-8")

    request = urllib.request.Request(
        "http://localhost:11434/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        response_data = json.loads(response.read().decode("utf-8"))

    if isinstance(response_data, dict) and "response" in response_data and isinstance(response_data["response"], str):
        result = json.loads(response_data["response"])
    else:
        result = response_data

    filenames = result["files"]

    if not isinstance(filenames, list):
        raise ValueError("Expected a JSON array in result['files']")

    safe_names = []
    seen = set()
    for name in filenames:
        if (
            isinstance(name, str)
            and name not in {"", ".", ".."}
            and "/" not in name
            and "\\" not in name
            and len(name) <= 100
            and Path(name).suffix.lower() in ALLOWED_EXTENSIONS
            and name not in seen
        ):
            seen.add(name)
            safe_names.append(name)
            if len(safe_names) == 8:
                break

    duration = time.perf_counter() - start_time
    print(f"Call took {duration:.4f}s")

    return safe_names


if __name__ == "__main__":
    print(generate_directory("/Finance"))

