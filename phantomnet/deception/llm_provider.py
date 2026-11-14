"""Local Ollama provider for PhantomNet's deception layer."""

import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DEFAULT_MODEL = "qwen2.5:1.5b"
DEFAULT_BASE_URL = os.getenv("PHANTOMNET_OLLAMA_BASE_URL", "http://127.0.0.1:11434")
DEFAULT_TIMEOUT = 120.0


class LLMProviderError(RuntimeError):
    """Raised when the local LLM cannot return a valid response."""


def generate_text(
    prompt: str,
    *,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
    response_format: str | None = None,
    num_predict: int | None = None,
) -> str:
    """Generate text through Ollama's local API.

    Generated text is untrusted data. This function never executes it.
    """
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be a non-empty string")

    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must be a non-empty string")

    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty string")

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("timeout must be a positive number")

    if response_format not in (None, "json"):
        raise ValueError("response_format must be None or 'json'")

    if num_predict is not None and (
        isinstance(num_predict, bool)
        or not isinstance(num_predict, int)
        or num_predict < 1
    ):
        raise ValueError("num_predict must be a positive integer")

    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
    }
    if response_format is not None:
        payload["format"] = response_format
    if num_predict is not None:
        payload["options"] = {"num_predict": num_predict}

    request = Request(
        url=f"{base_url.rstrip('/')}/api/generate",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise LLMProviderError(
            f"Ollama returned HTTP {exc.code}"
        ) from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise LLMProviderError(
            "Could not connect to Ollama or the request failed"
        ) from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LLMProviderError(
            "Ollama returned an invalid response"
        ) from exc

    if not isinstance(result, dict) or not isinstance(
        result.get("response"), str
    ):
        raise LLMProviderError(
            "Ollama response is missing generated text"
        )

    generated_text = result["response"].strip()
    if not generated_text:
        raise LLMProviderError("Ollama returned empty generated text")
    return generated_text
