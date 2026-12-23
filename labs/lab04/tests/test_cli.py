"""Integration tests for the Lab 4 CLI (offline mode, errors, and exit codes)."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as cli_main

SAMPLE_FILE = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


def test_cli_offline_sample_file_outputs_variant4_report(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running with --input reads local JSON, makes no HTTP calls, and returns 0."""
    monkeypatch.setattr(cli_main, "VARIANT_NUMBER", 4)

    exit_code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["cve_id"] == "CVE-2099-10001"
    assert report["variant"] == 4
    assert report["score"] == 9.8
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "userInteraction",
        "expected": "NONE",
    }
    assert report["observed"] == "NONE"
    assert report["decision"] == "review"


def test_cli_invalid_json_file_returns_exit_code_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Corrupted local JSON file prints an error to stderr and exits with 1."""
    broken_file = tmp_path / "broken.json"
    broken_file.write_text("{not valid json", encoding="utf-8")

    exit_code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(broken_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "JSON" in captured.err
    assert "Traceback" not in captured.err


def test_cli_missing_input_file_returns_exit_code_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing --input file prints an error to stderr and exits with 1."""
    missing_file = tmp_path / "does_not_exist.json"

    exit_code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(missing_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert captured.err.strip() != ""
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("bad_cve", ["cve-2099-10001", "CVE-2099-123", "INVALID"])
def test_cli_invalid_cve_format_returns_exit_code_2(
    capsys: pytest.CaptureFixture[str],
    bad_cve: str,
) -> None:
    """Invalid --cve format exits with code 2 and writes to stderr."""
    exit_code = cli_main.main(["--cve", bad_cve, "--input", str(SAMPLE_FILE)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "--cve" in captured.err


def test_cli_missing_cve_argument_exits_with_code_2(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Omitting required --cve argument raises SystemExit(2)."""
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main([])
    captured = capsys.readouterr()

    assert exc_info.value.code == 2
    assert captured.out == ""
    assert "--cve" in captured.err


@pytest.mark.parametrize("bad_variant", [0, 16, True, "4"])
def test_cli_invalid_variant_returns_exit_code_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_variant: Any,
) -> None:
    """Out-of-range or non-int VARIANT_NUMBER exits with code 2."""
    monkeypatch.setattr(cli_main, "VARIANT_NUMBER", bad_variant)

    exit_code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "варіанта" in captured.err


def test_cli_http_error_hides_secret_and_body(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """HTTP 404 exits with code 1 and never leaks API key or response body."""
    monkeypatch.setenv("NVD_API_KEY", "super-secret-token-999")
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.text = "sensitive error body"
    response.raise_for_status.side_effect = requests.HTTPError(
        "404 error with super-secret-token-999", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    exit_code = cli_main.main(["--cve", "CVE-2099-10001"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "404" in captured.err
    assert "super-secret-token-999" not in captured.err
    assert "sensitive error body" not in captured.err
    assert "Traceback" not in captured.err


def test_cli_network_timeout_returns_exit_code_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Network timeout exits with code 1 and prints a clean Ukrainian message."""
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("internal socket info")),
    )

    exit_code = cli_main.main(["--cve", "CVE-2099-10001"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "час очікування" in captured.err
    assert "internal socket info" not in captured.err
