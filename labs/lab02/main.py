"""Unified CLI entry point for Laboratory Work #2 (demo and analyze)."""

import argparse
import sys

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import add_analyze_arguments, run_analysis


def build_parser() -> argparse.ArgumentParser:
    """Create top-level CLI parser with demo and analyze subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description=(
            "Лабораторна робота №2 (Варіант 4): демонстрація ООП (demo) "
            "та аналізатор логів SSH auth.log (analyze)."
        ),
    )
    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
        help="Доступні команди",
    )

    subparsers.add_parser(
        "demo",
        help="Запустити демонстрацію Завдання 1 (ООП, сеанси, аудит).",
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запустити Завдання 2 (аналіз SSH auth.log на Bruteforce).",
    )
    add_analyze_arguments(analyze_parser)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Dispatch CLI command to demo or analyze."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        run_demo()
        return 0

    if args.command == "analyze":
        return run_analysis(
            auth_log=args.auth_log,
            threshold=args.threshold,
            window_min=args.window_min,
            output_json=args.output_json,
        )

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
