"""Task 1: Comprehensive password strength analyzer (Variant 4)."""

import os
import random
import string
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)

INITIAL_PASSWORDS = [
    "Security@2023",
    "pass",
    "MyStr0ng#Key",
    "root",
    "Advanc3d@Pass",
    "user",
    "Protec7!Pass",
    "1234",
    "Elite@Secur1ty",
    "admin123",
]

CRITERIA = {
    "min_length": 7,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

FORBIDDEN_PASSWORDS = {
    "pass",
    "root",
    "user",
    "1234",
    "admin123",
    "password",
}

SPECIAL_CHARS = set(string.punctuation)


def add_random_duplicates(
    passwords: list[str], count: int = 3
) -> tuple[list[str], list[tuple[int, str]]]:
    """Append random duplicate passwords to simulate password reuse."""
    extended = list(passwords)
    chosen = []
    for _ in range(count):
        idx = random.randrange(len(passwords))
        dup_password = passwords[idx]
        extended.append(dup_password)
        chosen.append((idx, dup_password))
    return extended, chosen


def evaluate_password(
    password: str,
    all_passwords: list[str],
    criteria: dict[str, int | bool],
    forbidden: set[str],
) -> str:
    """Evaluate password strength according to lab criteria."""
    min_len = int(criteria["min_length"])

    if password in forbidden or len(password) < min_len:
        return "Заборонений"

    has_digit = any(ch.isdigit() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_special = any(ch in SPECIAL_CHARS for ch in password)

    meets_digits = not criteria["require_digits"] or has_digit
    meets_upper = not criteria["require_upper"] or has_upper
    meets_special = not criteria["require_special"] or has_special
    meets_all = meets_digits and meets_upper and meets_special

    is_unique = all_passwords.count(password) == 1

    if meets_all:
        if len(password) >= min_len + 4 and is_unique:
            return "Дуже сильний"
        return "Сильний"

    groups_matched = sum([has_digit, has_upper, has_lower, has_special])
    if groups_matched >= 2:
        return "Середній"
    if groups_matched == 1:
        return "Слабкий"
    return "Заборонений"


def main() -> None:
    """Run password strength analysis and print results as a table."""
    print("=" * 72)
    print("ЗАВДАННЯ 1: КОМПЛЕКСНИЙ АНАЛІЗАТОР НАДІЙНОСТІ ПАРОЛІВ")
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("=" * 72)

    passwords, duplicated = add_random_duplicates(INITIAL_PASSWORDS, count=3)
    dup_info = ", ".join(f"[{idx}] {pwd}" for idx, pwd in duplicated)
    print(f"Додані дублікати (3 випадкові індекси): {dup_info}\n")

    header = f"{'№':<4} {'Пароль':<20} {'Довж.':<7} {'Унікальний':<12} {'Оцінка'}"
    print(header)
    print("-" * 72)

    for idx, pwd in enumerate(passwords, start=1):
        strength = evaluate_password(pwd, passwords, CRITERIA, FORBIDDEN_PASSWORDS)
        unique_label = "Так" if passwords.count(pwd) == 1 else "Ні"
        print(f"{idx:<4} {pwd:<20} {len(pwd):<7} {unique_label:<12} {strength}")


if __name__ == "__main__":
    main()
