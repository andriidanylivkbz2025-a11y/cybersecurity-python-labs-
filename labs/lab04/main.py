"""CLI entry point for Laboratory Work #4 (NVD CVE analysis utility)."""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_ID_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.ASCII)


def load_response(path: str | Path) -> Any:
    """Read and decode a UTF-8 JSON file containing an NVD response."""
    raw_text = Path(path).read_text(encoding="utf-8")
    return json.loads(raw_text)


def _is_valid_variant(variant: Any) -> bool:
    """Return True if variant is an int in 1..15 and not a bool."""
    return (
        not isinstance(variant, bool)
        and isinstance(variant, int)
        and 1 <= variant <= 15
    )


def _build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description=(
            "Утиліта для отримання та аналізу запису CVE з NVD API 2.0 "
            "або локального JSON-файла."
        ),
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор вразливості у форматі CVE-YYYY-NNNN (регістр важливий).",
    )
    parser.add_argument(
        "--input",
        dest="input_path",
        default=None,
        help="Шлях до локального JSON-файла з відповіддю NVD (без звернень до мережі).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CVE analysis CLI and return a process exit code."""
    if not _is_valid_variant(VARIANT_NUMBER):
        print(
            "Помилка конфігурації: номер варіанта має бути цілим числом від 1 до 15.",
            file=sys.stderr,
        )
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)

    if CVE_ID_PATTERN.fullmatch(args.cve) is None:
        print(
            "Помилка аргументу --cve: очікується формат CVE-YYYY-NNNN "
            "(великі латинські літери).",
            file=sys.stderr,
        )
        return 2

    if args.input_path is not None:
        try:
            payload = load_response(Path(args.input_path))
        except (OSError, UnicodeDecodeError):
            print(
                "Помилка читання локального файла з відповіддю NVD.",
                file=sys.stderr,
            )
            return 1
        except json.JSONDecodeError:
            print(
                "Помилка даних: не вдалося декодувати локальний JSON-файл.",
                file=sys.stderr,
            )
            return 1
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except requests.exceptions.Timeout:
            print(
                "Помилка мережі: перевищено час очікування відповіді від NVD API.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.ConnectionError:
            print(
                "Помилка мережі: не вдалося підключитися до NVD API.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.HTTPError as err:
            status_code = err.response.status_code if err.response is not None else None
            if status_code is not None:
                print(
                    f"HTTP-помилка NVD API: отримано статус {status_code}.",
                    file=sys.stderr,
                )
            else:
                print("HTTP-помилка під час запиту до NVD API.", file=sys.stderr)
            return 1
        except api_client.UnexpectedStatusError as err:
            print(
                f"Неочікуваний HTTP-статус відповіді NVD API: {err.status_code}.",
                file=sys.stderr,
            )
            return 1
        except (requests.exceptions.JSONDecodeError, json.JSONDecodeError):
            print(
                "Помилка даних: не вдалося декодувати JSON-відповідь від NVD API.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.RequestException:
            print(
                "Помилка мережевого запиту до NVD API.",
                file=sys.stderr,
            )
            return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as err:
        print(f"Помилка перевірки структури даних: {err}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
