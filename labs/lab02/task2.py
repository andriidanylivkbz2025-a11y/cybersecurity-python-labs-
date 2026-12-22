"""Task 2 (Variant 4): SSH / Linux auth.log bruteforce detector CLI."""

import argparse
import json
import logging
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger("ssh_auth_analyzer")

# Matches syslog sshd authentication events, including "invalid user <name>"
SSH_EVENT_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<status>Failed|Accepted)\s+password\s+for\s+"
    r"(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)

DEFAULT_LOG_YEAR = 2026


@dataclass(frozen=True)
class AuthEvent:
    """Parsed SSH authentication log event."""

    timestamp: datetime
    status: str
    username: str
    ip: str
    port: int


@dataclass(frozen=True)
class BruteforceAlert:
    """Detected bruteforce incident summary for a single source IP."""

    ip: str
    total_failures: int
    max_attempts_in_window: int
    window_start: datetime
    window_end: datetime
    target_users: list[str]
    compromised_after_failures: bool
    accepted_users: list[str]


def positive_int(value: str) -> int:
    """Validate that a CLI argument is a strictly positive integer."""
    try:
        parsed = int(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError(
            f"Очікується ціле число, отримано: {value!r}"
        ) from err
    if parsed <= 0:
        raise argparse.ArgumentTypeError(
            f"Значення має бути більшим за 0, отримано: {parsed}"
        )
    return parsed


def parse_auth_line(line: str, year: int = DEFAULT_LOG_YEAR) -> AuthEvent | None:
    """Parse a single auth.log line into an AuthEvent or None."""
    match = SSH_EVENT_PATTERN.match(line.strip())
    if match is None:
        return None

    ts_raw = f"{year} {match.group('month')} {match.group('day')} {match.group('time')}"
    timestamp = datetime.strptime(ts_raw, "%Y %b %d %H:%M:%S")
    return AuthEvent(
        timestamp=timestamp,
        status=match.group("status").lower(),
        username=match.group("user"),
        ip=match.group("ip"),
        port=int(match.group("port")),
    )


def load_auth_events(
    log_path: Path, year: int = DEFAULT_LOG_YEAR
) -> tuple[list[AuthEvent], int, int]:
    """Read auth.log and return (events, total_lines, skipped_lines)."""
    if not log_path.exists():
        raise FileNotFoundError(f"Файл журналу не знайдено: {log_path}")
    if log_path.is_dir():
        raise IsADirectoryError(f"Вказано каталог замість файлу журналу: {log_path}")

    events: list[AuthEvent] = []
    total_lines = 0
    skipped_lines = 0

    with log_path.open("r", encoding="utf-8") as log_file:
        for line_num, raw_line in enumerate(log_file, start=1):
            if not raw_line.strip():
                continue
            total_lines += 1
            event = parse_auth_line(raw_line, year=year)
            if event is None:
                skipped_lines += 1
                logger.warning(
                    "Рядок %d не відповідає формату SSH auth.log — пропущено.",
                    line_num,
                )
                continue
            events.append(event)

    return events, total_lines, skipped_lines


def detect_bruteforce(
    events: list[AuthEvent],
    threshold: int,
    window_min: int,
) -> list[BruteforceAlert]:
    """Detect IPs exceeding threshold failed logins within window_min."""
    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    accepted_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)

    for event in events:
        if event.status == "failed":
            failures_by_ip[event.ip].append(event)
        elif event.status == "accepted":
            accepted_by_ip[event.ip].append(event)

    window_delta = timedelta(minutes=window_min)
    alerts: list[BruteforceAlert] = []

    for ip, failed_events in failures_by_ip.items():
        sorted_fails = sorted(failed_events, key=lambda item: item.timestamp)
        sliding: deque[AuthEvent] = deque()
        best_count = 0
        best_start = sorted_fails[0].timestamp
        best_end = sorted_fails[0].timestamp

        for evt in sorted_fails:
            sliding.append(evt)
            while sliding and evt.timestamp - sliding[0].timestamp > window_delta:
                sliding.popleft()
            if len(sliding) > best_count:
                best_count = len(sliding)
                best_start = sliding[0].timestamp
                best_end = sliding[-1].timestamp

        if best_count >= threshold:
            target_users = sorted({evt.username for evt in sorted_fails})
            ip_accepts = accepted_by_ip.get(ip, [])
            later_accepts = [acc for acc in ip_accepts if acc.timestamp >= best_start]
            accepted_users = sorted({acc.username for acc in later_accepts})
            alerts.append(
                BruteforceAlert(
                    ip=ip,
                    total_failures=len(sorted_fails),
                    max_attempts_in_window=best_count,
                    window_start=best_start,
                    window_end=best_end,
                    target_users=target_users,
                    compromised_after_failures=bool(later_accepts),
                    accepted_users=accepted_users,
                )
            )

    alerts.sort(key=lambda item: (-item.total_failures, item.ip))
    return alerts


def export_json_report(
    output_path: Path,
    log_path: Path,
    threshold: int,
    window_min: int,
    events: list[AuthEvent],
    alerts: list[BruteforceAlert],
) -> None:
    """Write structured bruteforce analysis report and blocklist to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source_log": str(log_path),
        "threshold": threshold,
        "window_minutes": window_min,
        "total_events": len(events),
        "failed_events": sum(1 for evt in events if evt.status == "failed"),
        "accepted_events": sum(1 for evt in events if evt.status == "accepted"),
        "blocklist": [alert.ip for alert in alerts],
        "alerts": [
            {
                "ip": alert.ip,
                "total_failures": alert.total_failures,
                "max_attempts_in_window": alert.max_attempts_in_window,
                "window_start": alert.window_start.strftime("%Y-%m-%d %H:%M:%S"),
                "window_end": alert.window_end.strftime("%Y-%m-%d %H:%M:%S"),
                "target_users": alert.target_users,
                "compromised_after_failures": (alert.compromised_after_failures),
                "accepted_users": alert.accepted_users,
            }
            for alert in alerts
        ],
    }
    with output_path.open("w", encoding="utf-8") as out_file:
        json.dump(payload, out_file, ensure_ascii=False, indent=2)


def configure_logging() -> None:
    """Configure console logging format for the CLI utility."""
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
        force=True,
    )


def add_analyze_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach Variant 4 SSH auth.log CLI arguments to an argparse parser."""
    parser.add_argument(
        "--auth-log",
        type=Path,
        required=True,
        help="Шлях до файлу журналу автентифікації (наприклад, auth.log).",
    )
    parser.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="Поріг невдалих спроб у вікні для тривоги (дефолт: 5).",
    )
    parser.add_argument(
        "--window-min",
        type=positive_int,
        default=5,
        help="Ширина часового вікна у хвилинах (дефолт: 5).",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Необов'язковий шлях для збереження JSON-звіту та blocklist.",
    )


def run_analysis(
    auth_log: Path,
    threshold: int = 5,
    window_min: int = 5,
    output_json: Path | None = None,
) -> int:
    """Execute full SSH auth.log analysis and return process exit code."""
    configure_logging()
    logger.info("Analyzing authentication events in %s...", auth_log)

    try:
        events, total_lines, skipped_lines = load_auth_events(auth_log)
    except FileNotFoundError as err:
        logger.error("%s", err)
        return 1
    except IsADirectoryError as err:
        logger.error("%s", err)
        return 1
    except PermissionError as err:
        logger.error("Немає прав доступу до файлу: %s", err)
        return 1
    except OSError as err:
        logger.error("Помилка вводу-виводу при читанні файлу: %s", err)
        return 1

    if not events:
        logger.warning(
            "У файлі %s не знайдено коректних подій SSH (рядків: %d).",
            auth_log,
            total_lines,
        )
        return 0

    timestamps = [evt.timestamp for evt in events]
    start_ts = min(timestamps).strftime("%Y-%m-%d %H:%M:%S")
    end_ts = max(timestamps).strftime("%Y-%m-%d %H:%M:%S")
    failed_total = sum(1 for evt in events if evt.status == "failed")
    accepted_total = sum(1 for evt in events if evt.status == "accepted")

    logger.info(
        "Processed %d lines (%d valid events: %d failed, %d accepted, "
        "%d skipped) | Time range: %s - %s",
        total_lines,
        len(events),
        failed_total,
        accepted_total,
        skipped_lines,
        start_ts,
        end_ts,
    )

    alerts = detect_bruteforce(
        events=events,
        threshold=threshold,
        window_min=window_min,
    )

    print("\n=== SSH Bruteforce Detection Results ===")
    print(f"Failed Attempts Threshold: >={threshold} attempts in {window_min} minutes")

    if not alerts:
        print("Підозрілої активності перебору паролів не виявлено.")
    else:
        for alert in alerts:
            users_str = ", ".join(alert.target_users)
            logger.error(
                "Bruteforce Detected! IP: %s | Total Failures: %d "
                "(Peak: %d in %d min) | Target Users: %s",
                alert.ip,
                alert.total_failures,
                alert.max_attempts_in_window,
                window_min,
                users_str,
            )
            if alert.compromised_after_failures:
                acc_str = ", ".join(alert.accepted_users)
                logger.error(
                    "CRITICAL: Possible Compromise! IP %s succeeded login "
                    "after bruteforce for user(s): %s",
                    alert.ip,
                    acc_str,
                )

    print("\n=== Recommended Blocklist (IPs) ===")
    if alerts:
        for alert in alerts:
            print(alert.ip)
    else:
        print("(порожньо)")

    if output_json is not None:
        try:
            export_json_report(
                output_path=output_json,
                log_path=auth_log,
                threshold=threshold,
                window_min=window_min,
                events=events,
                alerts=alerts,
            )
            logger.info("Exported blocklist to %s", output_json)
        except PermissionError as err:
            logger.error(
                "Немає прав для запису JSON-звіту %s: %s",
                output_json,
                err,
            )
            return 1
        except OSError as err:
            logger.error(
                "Не вдалося зберегти JSON-звіт %s: %s",
                output_json,
                err,
            )
            return 1

    return 0


def build_standalone_parser() -> argparse.ArgumentParser:
    """Build argument parser for running task2.py directly."""
    parser = argparse.ArgumentParser(
        description=(
            "Варіант 4: Парсер логів автентифікації SSH / Linux auth.log "
            "для виявлення атак підбору паролів (Bruteforce)."
        )
    )
    add_analyze_arguments(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for standalone CLI execution."""
    parser = build_standalone_parser()
    args = parser.parse_args(argv)
    return run_analysis(
        auth_log=args.auth_log,
        threshold=args.threshold,
        window_min=args.window_min,
        output_json=args.output_json,
    )


if __name__ == "__main__":
    sys.exit(main())
