
import json
import urllib.request
from pathlib import Path

MODEL = "llama3.2:3b"
LORE_PATH = Path("data/company/lore.txt")


def generate_directory(path: str) -> list[str]:
    lore = LORE_PATH.read_text(encoding="utf-8")

    prompt = f"""
You generate synthetic directory listings for a fake company.

Company context:
{lore}

Requested directory: {path}

Return ONLY a JSON array of filenames.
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
        result = json.loads(response.read().decode("utf-8"))

    filenames = json.loads(result["response"])

    if not isinstance(filenames, list):
        raise ValueError("Expected a JSON array")

    safe_names = []
    for name in filenames:
        if (
            isinstance(name, str)
            and name not in {"", ".", ".."}
            and "/" not in name
            and "\\" not in name
            and len(name) <= 100
        ):
            safe_names.append(name)

    return safe_names


if __name__ == "__main__":
    print(generate_directory("/Finance"))
