"""HTTP client for NVD CVE API 2.0."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT: tuple[float, int] = (3.05, 10)
API_KEY_ENV_VAR = "NVD_API_KEY"


class UnexpectedStatusError(RuntimeError):
    """Raised when NVD API returns a non-200 HTTP status without raising."""

    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"Unexpected HTTP status code: {status_code}")


def build_headers() -> dict[str, str]:
    """Build HTTP headers for NVD API, reading NVD_API_KEY at call time."""
    headers = {"Accept": "application/json"}
    raw_key = os.getenv(API_KEY_ENV_VAR)
    if raw_key is not None:
        cleaned_key = raw_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Fetch raw JSON payload for a single CVE identifier from NVD API 2.0."""
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
