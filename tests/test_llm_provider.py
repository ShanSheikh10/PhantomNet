import json
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import pytest

from phantomnet.deception.llm_provider import (
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    LLMProviderError,
    generate_text,
)


def mock_response(payload):
    response = MagicMock()
    response.__enter__.return_value = response
    response.read.return_value = json.dumps(payload).encode("utf-8")
    return response


def test_generate_text_returns_response():
    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        return_value=mock_response({"response": "Fictional lab banner"}),
    ) as mocked_urlopen:
        result = generate_text("Create a fictional banner")

    assert result == "Fictional lab banner"
    request = mocked_urlopen.call_args.args[0]
    assert request.full_url == f"{DEFAULT_BASE_URL}/api/generate"

    payload = json.loads(request.data.decode("utf-8"))
    assert payload["model"] == DEFAULT_MODEL
    assert payload["prompt"] == "Create a fictional banner"
    assert payload["stream"] is False


def test_generate_text_strips_whitespace():
    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        return_value=mock_response({"response": "  hello  \n"}),
    ):
        assert generate_text("Test prompt") == "hello"


@pytest.mark.parametrize("prompt", ["", " ", "\n", None, 123])
def test_generate_text_rejects_invalid_prompt(prompt):
    with pytest.raises(ValueError, match="prompt"):
        generate_text(prompt)


@pytest.mark.parametrize("model", ["", " ", None])
def test_generate_text_rejects_invalid_model(model):
    with pytest.raises(ValueError, match="model"):
        generate_text("Test prompt", model=model)


@pytest.mark.parametrize("timeout", [0, -1, True, "30", None])
def test_generate_text_rejects_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="timeout"):
        generate_text("Test prompt", timeout=timeout)


def test_generate_text_reports_connection_failure():
    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        side_effect=URLError("connection refused"),
    ):
        with pytest.raises(LLMProviderError, match="connect"):
            generate_text("Test prompt")


def test_generate_text_rejects_malformed_json():
    response = MagicMock()
    response.__enter__.return_value = response
    response.read.return_value = b"{invalid json"

    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        return_value=response,
    ):
        with pytest.raises(LLMProviderError, match="invalid response"):
            generate_text("Test prompt")


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"response": None},
        {"response": 42},
    ],
)
def test_generate_text_rejects_missing_or_invalid_text(payload):
    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        return_value=mock_response(payload),
    ):
        with pytest.raises(LLMProviderError, match="missing generated text"):
            generate_text("Test prompt")


@pytest.mark.parametrize("text", ["", "   ", "\n\t"])
def test_generate_text_rejects_empty_or_whitespace_response(text):
    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        return_value=mock_response({"response": text}),
    ):
        with pytest.raises(LLMProviderError, match="empty generated text"):
            generate_text("Test prompt")


def test_generate_text_reports_http_error():
    from urllib.error import HTTPError

    error = HTTPError(
        url=f"{DEFAULT_BASE_URL}/api/generate",
        code=404,
        msg="model not found",
        hdrs=None,
        fp=None,
    )

    with patch(
        "phantomnet.deception.llm_provider.urlopen",
        side_effect=error,
    ):
        with pytest.raises(LLMProviderError, match="HTTP 404"):
            generate_text("Test prompt")
