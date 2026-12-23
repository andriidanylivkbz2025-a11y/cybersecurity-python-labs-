"""Validation and variant-based CVSS v3.1 analysis for NVD CVE responses."""

import math
from typing import Any, NoReturn

ALLOWED_CVSS_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def _raise_validation_error(message: str) -> NoReturn:
    """Raise ValueError for NVD data contract violations."""
    raise ValueError(message)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """Validate that value is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        _raise_validation_error(f"Поле {field_name} має бути непорожнім рядком.")
    return value


def _validate_base_score(value: Any) -> float | int:
    """Validate that CVSS baseScore is a finite number in [0, 10] and not bool."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        _raise_validation_error("Поле cvssData.baseScore має бути числом (не bool).")
    if not math.isfinite(value) or not 0 <= value <= 10:
        _raise_validation_error(
            "Поле cvssData.baseScore має бути скінченним числом від 0 до 10."
        )
    return value


def _extract_english_description(cve: dict[str, Any]) -> str | None:
    """Validate optional descriptions list and pick the first non-empty en text."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        _raise_validation_error("Поле cve.descriptions має бути списком.")

    selected_description: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            _raise_validation_error(
                "Кожен елемент cve.descriptions має бути словником."
            )
        if "lang" not in item or "value" not in item:
            _raise_validation_error(
                "Кожен елемент cve.descriptions має містити поля lang і value."
            )
        lang = item["lang"]
        text = item["value"]
        if not isinstance(lang, str) or not isinstance(text, str):
            _raise_validation_error(
                "Поля lang і value у cve.descriptions мають бути рядками."
            )
        if selected_description is None and lang == "en" and text.strip():
            selected_description = text
    return selected_description


def _select_cvss_v31_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Validate metrics.cvssMetricV31 and select Primary or first entry."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        _raise_validation_error("Поле cve.metrics має бути словником.")

    if "cvssMetricV31" not in metrics:
        return None
    cvss_list = metrics["cvssMetricV31"]
    if not isinstance(cvss_list, list):
        _raise_validation_error("Поле metrics.cvssMetricV31 має бути списком.")
    if not cvss_list:
        return None

    for entry in cvss_list:
        if not isinstance(entry, dict):
            _raise_validation_error(
                "Кожен елемент metrics.cvssMetricV31 має бути словником."
            )

    for entry in cvss_list:
        if entry.get("type") == "Primary":
            return entry
    return cvss_list[0]


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Validate an NVD CVE API 2.0 payload and return an internal record dict.

    Internal record structure (or None when vulnerabilities is empty):
        {
            "cve_id": str,
            "description": str | None,
            "vuln_status": str | None,
            "cvss_version": str | None,
            "score": float | int | None,
            "score_source": str | None,
            "vector": str | None,
            "cvss_data": dict[str, Any] | None,
        }

    Variant-specific cvssData field validation is intentionally deferred to
    build_report(), which receives the variant number.
    """
    _require_non_empty_str(cve_id, "cve_id")
    if not isinstance(payload, dict):
        _raise_validation_error("Відповідь NVD має бути JSON-об'єктом.")

    if "vulnerabilities" not in payload:
        _raise_validation_error(
            "У відповіді відсутнє обов'язкове поле vulnerabilities."
        )
    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        _raise_validation_error("Поле vulnerabilities має бути списком.")
    if len(vulnerabilities) == 0:
        return None
    if len(vulnerabilities) > 1:
        _raise_validation_error(
            "Очікується нуль або один елемент у полі vulnerabilities."
        )

    wrapper = vulnerabilities[0]
    if not isinstance(wrapper, dict):
        _raise_validation_error("Елемент vulnerabilities має бути словником.")
    cve = wrapper.get("cve")
    if not isinstance(cve, dict):
        _raise_validation_error("Елемент vulnerabilities має містити словник cve.")

    actual_cve_id = cve.get("id")
    if not isinstance(actual_cve_id, str) or actual_cve_id != cve_id:
        _raise_validation_error("Ідентифікатор cve.id не збігається із запитаним CVE.")

    vuln_status: str | None = None
    if "vulnStatus" in cve:
        vuln_status = _require_non_empty_str(cve["vulnStatus"], "cve.vulnStatus")

    description = _extract_english_description(cve)

    record: dict[str, Any] = {
        "cve_id": actual_cve_id,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return record

    selected_metric = _select_cvss_v31_metric(cve)
    if selected_metric is None:
        return record

    cvss_data = selected_metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        _raise_validation_error(
            "Вибрана оцінка CVSS v3.1 має містити словник cvssData."
        )

    if "baseScore" not in cvss_data:
        _raise_validation_error("У cvssData відсутнє обов'язкове поле baseScore.")
    score = _validate_base_score(cvss_data["baseScore"])

    cvss_version: str | None = None
    if "version" in cvss_data:
        cvss_version = _require_non_empty_str(cvss_data["version"], "cvssData.version")
        if cvss_version != "3.1":
            _raise_validation_error("Поле cvssData.version має дорівнювати '3.1'.")

    vector: str | None = None
    if "vectorString" in cvss_data:
        vector = _require_non_empty_str(
            cvss_data["vectorString"], "cvssData.vectorString"
        )

    score_source: str | None = None
    if "source" in selected_metric:
        score_source = _require_non_empty_str(
            selected_metric["source"], "cvssMetricV31.source"
        )

    record["cvss_version"] = cvss_version
    record["score"] = score
    record["score_source"] = score_source
    record["vector"] = vector
    record["cvss_data"] = dict(cvss_data)
    return record


def get_variant_rule(variant: int) -> dict[str, Any]:
    """Validate variant number (1..15, not bool) and return a copy of its rule."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        _raise_validation_error("Номер варіанта має бути цілим числом від 1 до 15.")
    if variant not in VARIANT_RULES:
        _raise_validation_error("Номер варіанта має лежати в діапазоні від 1 до 15.")
    return dict(VARIANT_RULES[variant])


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Apply the variant rule to an extracted record and build the JSON report."""
    _require_non_empty_str(cve_id, "cve_id")
    rule = get_variant_rule(variant)

    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    if not isinstance(record, dict):
        _raise_validation_error("Внутрішній запис record має бути словником або None.")

    vuln_status = record.get("vuln_status")
    description = record.get("description")
    report["description"] = description
    report["vuln_status"] = vuln_status

    if vuln_status == "Rejected":
        report["decision"] = "rejected"
        return report

    if vuln_status is None:
        report["decision"] = "insufficient_data"
        return report

    score = record.get("score")
    cvss_data = record.get("cvss_data")
    if score is None or cvss_data is None:
        report["decision"] = "insufficient_data"
        return report

    if not isinstance(cvss_data, dict):
        _raise_validation_error("Поле cvss_data у записі має бути словником.")
    validated_score = _validate_base_score(score)

    report["cvss_version"] = record.get("cvss_version")
    report["score"] = validated_score
    report["score_source"] = record.get("score_source")
    report["vector"] = record.get("vector")

    field_name = rule["field"]
    if field_name not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed = cvss_data[field_name]
    allowed_values = ALLOWED_CVSS_VALUES[field_name]
    if not isinstance(observed, str) or observed not in allowed_values:
        _raise_validation_error(f"Недопустиме значення поля cvssData.{field_name}.")

    report["observed"] = observed
    if validated_score >= rule["threshold"] and observed == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
