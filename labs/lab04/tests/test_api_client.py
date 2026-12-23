"""Unit tests for the NVD API HTTP client using monkeypatch and Mock."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client


def test_build_headers_without_key() -> None:
    """Without NVD_API_KEY, only Accept header is returned."""
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("blank_value", ["", "   ", "\t\n"])
def test_build_headers_ignores_blank_key(
    monkeypatch: pytest.MonkeyPatch,
    blank_value: str,
) -> None:
    """Empty or whitespace-only NVD_API_KEY does not add apiKey header."""
    monkeypatch.setenv("NVD_API_KEY", blank_value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_strips_fake_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-empty NVD_API_KEY is trimmed and passed in apiKey header."""
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key-123",
    }


def test_fetch_uses_expected_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """fetch_response sends exact URL, params, headers, timeout, and redirect flag."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_forwards_api_key_header(monkeypatch: pytest.MonkeyPatch) -> None:
    """fetch_response includes trimmed apiKey header when NVD_API_KEY is set."""
    monkeypatch.setenv("NVD_API_KEY", " demo-key ")
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = {"vulnerabilities": []}

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_response("CVE-2099-10001")
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json", "apiKey": "demo-key"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )


def test_fetch_raises_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP error raised by raise_for_status propagates to the caller."""
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.raise_for_status.side_effect = requests.HTTPError(
        "404 Client Error", response=response
    )

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.HTTPError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")
    assert exc_info.value.response is response


def test_fetch_raises_on_redirect_status(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-200 status (e.g. 302 redirect) raises UnexpectedStatusError."""
    response = Mock(spec=requests.Response)
    response.status_code = 302
    response.raise_for_status.return_value = None

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")
    assert exc_info.value.status_code == 302


def test_fetch_raises_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Network timeout from requests.get propagates."""
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("timed out")),
    )

    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_raises_json_decode_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Invalid JSON body propagates requests.exceptions.JSONDecodeError."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")
