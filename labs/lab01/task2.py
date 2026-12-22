"""Task 2: Multi-level access control system (Variant 4)."""

import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)

USERS = {
    "ciso_office": {
        "role": "ciso",
        "clearance": 4,
        "department": "Executive",
        "active": True,
    },
    "threat_hunter": {
        "role": "threat_analyst",
        "clearance": 3,
        "department": "Threat Intel",
        "active": True,
    },
    "junior_dev": {
        "role": "junior_developer",
        "clearance": 2,
        "department": "Development",
        "active": True,
    },
    "visitor_acc": {
        "role": "visitor",
        "clearance": 1,
        "department": "Guest",
        "active": True,
    },
    "legacy_sys": {
        "role": "legacy",
        "clearance": 2,
        "department": "Legacy",
        "active": False,
    },
}

RESOURCES = [
    ("threat_intelligence", 4),
    ("malware_samples", 3),
    ("coding_guidelines", 2),
    ("visitor_wifi", 1),
    ("strategic_plans", 4),
    ("demo_environment", 1),
    ("risk_assessments", 3),
    ("crypto_keys", 4),
    ("api_documentation", 2),
    ("guest_portal", 1),
]

SECURITY_LEVELS = ("Guest", "Employee", "Privileged", "Executive")
BLOCKED_USERS = {"legacy_sys", "malicious_user", "expired_guest"}


def display_resources(
    resources: list[tuple[str, int]], levels: tuple[str, ...]
) -> None:
    """Display all system resources with text security level names."""
    print("Перелік ресурсів системи та їх рівні безпеки:")
    print(f"{'№':<4} {'Ресурс':<24} {'Рівень безпеки'}")
    print("-" * 50)
    for idx, (res_name, res_level) in enumerate(resources, start=1):
        level_text = levels[res_level - 1]
        print(f"{idx:<4} {res_name:<24} {level_text}")
    print()


def check_access(
    username: str,
    resource_level: int,
    users: dict[str, dict[str, object]],
    blocked: set[str],
) -> str:
    """Evaluate whether a user is allowed to access a resource."""
    user_data = users.get(username)
    if user_data is None:
        return "DENY (User not found)"
    if username in blocked:
        return "DENY (User is blocked)"
    if not user_data.get("active", False):
        return "DENY (Account inactive)"
    clearance = int(user_data.get("clearance", 0))
    if clearance >= resource_level:
        return "ALLOW"
    return "DENY (Insufficient clearance)"


def main() -> None:
    """Run access control checks for all users and resources."""
    print("=" * 72)
    print("ЗАВДАННЯ 2: БАГАТОРІВНЕВА СИСТЕМА КОНТРОЛЮ ДОСТУПУ")
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("=" * 72)

    display_resources(RESOURCES, SECURITY_LEVELS)

    print("Результати перевірки доступу:")
    print("-" * 72)
    test_usernames = [*USERS.keys(), "unknown_user"]

    for username in test_usernames:
        for res_name, res_level in RESOURCES:
            decision = check_access(username, res_level, USERS, BLOCKED_USERS)
            print(f"user={username} resource={res_name} -> {decision}")


if __name__ == "__main__":
    main()
