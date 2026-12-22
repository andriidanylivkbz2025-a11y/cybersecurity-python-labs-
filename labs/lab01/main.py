"""Main entry point demonstrating all tasks of Laboratory Work #1."""

import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from labs.lab01 import task1, task2, task3


def main() -> None:
    """Execute Task 1, Task 2, and Task 3 sequentially."""
    task1.main()
    print()
    task2.main()
    print()
    task3.main()


if __name__ == "__main__":
    main()
