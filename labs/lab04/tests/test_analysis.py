"""Unit tests for NVD payload validation and Variant 4 CVSS v3.1 analysis."""

import copy
from typing import Any

import pytest

from labs.lab04 import analysis

SAMPLE_CVE_ID = "CVE-2099-10001"
VARIANT_4 = 4


def _set_cvss_field(payload: dict[str, Any], key: str, value: Any) -> dict[str, Any]:
    """Modify a cvssData field on a deep copy of payload."""
    updated = copy.deepcopy(payload)
    updated["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        key
    ] = value
    return updated


@pytest.mark.parametrize(
    ("score", "user_interaction", "expected_decision"),
    [
        (7.9, "NONE", "other"),
        (8.0, "NONE", "review"),
        (8.1, "NONE", "review"),
        (9.8, "NONE", "review"),
        (9.8, "REQUIRED", "other"),
        (8.0, "REQUIRED", "other"),
    ],
)
def test_variant4_threshold_and_metric_decision(
    sample_payload: dict[str, Any],
    score: float,
    user_interaction: str,
    expected_decision: str,
) -> None:
    """Check Variant 4 rule below, at, and above threshold 8.0 and for UI mismatch."""
    payload = _set_cvss_field(sample_payload, "baseScore", score)
    payload = _set_cvss_field(payload, "userInteraction", user_interaction)
    original_snapshot = copy.deepcopy(payload)

    record = analysis.extract_record(payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert payload == original_snapshot
    assert report == {
        "cve_id": SAMPLE_CVE_ID,
        "variant": VARIANT_4,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": score,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 8.0,
            "field": "userInteraction",
            "expected": "NONE",
        },
        "observed": user_interaction,
        "decision": expected_decision,
    }


def test_not_found_returns_null_data_fields() -> None:
    """Empty vulnerabilities list produces not_found with null data fields."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    record = analysis.extract_record(payload, SAMPLE_CVE_ID)

    assert record is None
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)
    assert report == {
        "cve_id": SAMPLE_CVE_ID,
        "variant": VARIANT_4,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 8.0,
            "field": "userInteraction",
            "expected": "NONE",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_status_skips_metrics_and_returns_rejected(
    sample_payload: dict[str, Any],
) -> None:
    """Rejected CVE returns rejected without evaluating CVSS metrics."""
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    sample_payload["vulnerabilities"][0]["cve"]["metrics"] = "broken-but-ignored"

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["cvss_version"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["observed"] is None


def test_missing_vuln_status_returns_insufficient_data_without_metrics(
    sample_payload: dict[str, Any],
) -> None:
    """Missing vulnStatus returns insufficient_data without analyzing scores."""
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    sample_payload["vulnerabilities"][0]["cve"]["metrics"] = None

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_cvss_v31_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Analyzed CVE without cvssMetricV31 produces insufficient_data."""
    sample_payload["vulnerabilities"][0]["cve"]["metrics"] = {
        "cvssMetricV2": [{"source": "nvd@nist.gov", "cvssData": {"baseScore": 9.3}}]
    }

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Missing userInteraction field results in insufficient_data, not error."""
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["userInteraction"]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad_ui", [None, "", "UNKNOWN", 123, True])
def test_invalid_variant_field_value_raises_value_error(
    sample_payload: dict[str, Any],
    bad_ui: Any,
) -> None:
    """Invalid or null userInteraction triggers ValueError in build_report."""
    payload = _set_cvss_field(sample_payload, "userInteraction", bad_ui)
    record = analysis.extract_record(payload, SAMPLE_CVE_ID)

    with pytest.raises(ValueError):
        analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)


@pytest.mark.parametrize(
    "bad_score",
    [True, False, "9.8", -0.1, 10.1, float("nan"), float("inf"), float("-inf"), None],
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    """Non-numeric, bool, infinite, NaN, or out-of-range baseScore fails validation."""
    payload = _set_cvss_field(sample_payload, "baseScore", bad_score)
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE_ID)


def test_primary_metric_takes_priority_over_earlier_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """First Primary metric overrides an earlier Secondary entry."""
    primary_metric = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    secondary_metric = {
        "source": "cna@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
            "userInteraction": "REQUIRED",
            "baseScore": 4.2,
        },
    }
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_metric,
        primary_metric,
    ]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "NONE"
    assert report["decision"] == "review"


def test_first_metric_selected_when_no_primary_exists(
    sample_payload: dict[str, Any],
) -> None:
    """Without a Primary entry, the first cvssMetricV31 entry is selected."""
    first_secondary = {
        "source": "cna-first@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
            "userInteraction": "REQUIRED",
            "baseScore": 8.8,
        },
    }
    second_secondary = {
        "source": "cna-second@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "userInteraction": "NONE",
            "baseScore": 9.8,
        },
    }
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first_secondary,
        second_secondary,
    ]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, VARIANT_4)

    assert report["score"] == 8.8
    assert report["score_source"] == "cna-first@example.org"
    assert report["observed"] == "REQUIRED"
    assert report["decision"] == "other"


def test_extract_record_rejects_mismatched_cve_id(
    sample_payload: dict[str, Any],
) -> None:
    """Mismatched cve.id raises ValueError."""
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, "CVE-2099-99999")


def test_extract_record_rejects_wrong_cvss_version(
    sample_payload: dict[str, Any],
) -> None:
    """Non-3.1 cvssData.version raises ValueError."""
    payload = _set_cvss_field(sample_payload, "version", "3.0")
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE_ID)


def test_extract_record_rejects_null_metrics_and_null_cvss_list(
    sample_payload: dict[str, Any],
) -> None:
    """Explicit null for metrics or cvssMetricV31 raises ValueError."""
    p1 = copy.deepcopy(sample_payload)
    p1["vulnerabilities"][0]["cve"]["metrics"] = None
    with pytest.raises(ValueError):
        analysis.extract_record(p1, SAMPLE_CVE_ID)

    p2 = copy.deepcopy(sample_payload)
    p2["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = None
    with pytest.raises(ValueError):
        analysis.extract_record(p2, SAMPLE_CVE_ID)
