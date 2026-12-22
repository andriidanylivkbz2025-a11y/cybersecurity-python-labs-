"""Task 3: Secure hashing, CSV database, and JSON event logging."""

import csv
import hashlib
import json
import os
import sys
from datetime import datetime
from functools import wraps
from pathlib import Path

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)

# Variant 4 parameters: sha512, minimum password length = 14
HASH_ALGORITHM = "sha512"
MIN_PASSWORD_LENGTH = 14
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_CSV_PATH = DATA_DIR / "users.csv"
LOG_JSON_PATH = DATA_DIR / "log.json"

USERS_TO_REGISTER = (
    ("ciso_office", "ExecSecure#2026!"),
    ("threat_hunter", "Hunt3r@Intel2026"),
    ("junior_dev", "DevCode$Safe2026"),
    ("visitor_acc", "GuestPass!987654"),
    ("sec_auditor", "AuditLog#2026Key"),
    ("net_engineer", "Firewall@Rule2026"),
    ("soc_analyst", "SiemAlert!2026Ok"),
    ("db_operator", "OperaDb#Admin2026"),
    ("incident_lead", "Resp0nse@Plan2026"),
    ("crypto_admin", "Sha512Salt!2026X"),
)

users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Raised when a password fails minimum length validation."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Return hex SHA-512 hash of password concatenated with salt."""
    if not password or not salt:
        raise ValueError("Пароль та сіль не можуть бути порожніми.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Довжина пароля має бути не менше {MIN_PASSWORD_LENGTH} символів."
        )
    hasher = hashlib.new(HASH_ALGORITHM)
    hasher.update((password + salt).encode("utf-8"))
    return hasher.hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Create a (username, password_hash) tuple using personal salt."""
    if not username:
        raise ValueError("Логін не може бути порожнім.")
    password_hash = generate_hash(password, salt=PERSONAL_SALT)
    return username, password_hash


def create_users(users_list: tuple[tuple[str, str], ...]) -> None:
    """Hash all users and store them in labs/lab01/data/users.csv."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with USERS_CSV_PATH.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["username", "password_hash"])
        for username, password in users_list:
            record = create_user(username, password)
            writer.writerow(record)


def load_users_db() -> list[tuple[str, str]]:
    """Load registered users from users.csv into memory."""
    loaded: list[tuple[str, str]] = []
    with USERS_CSV_PATH.open("r", newline="", encoding="utf-8") as csv_file:
        reader = csv.reader(csv_file)
        next(reader, None)  # Skip header row
        for row in reader:
            if len(row) == 2:
                loaded.append((row[0], row[1]))
    return loaded


def print_users_table(records: list[tuple[str, str]]) -> None:
    """Print loaded users database as a structured table."""
    print(f"\nБаза користувачів ({USERS_CSV_PATH.name}):")
    print(f"{'№':<4} {'Логін':<18} {'Хеш (SHA-512, скорочено)'}")
    print("-" * 72)
    for idx, (username, pwd_hash) in enumerate(records, start=1):
        short_hash = f"{pwd_hash[:24]}...{pwd_hash[-12:]}"
        print(f"{idx:<4} {username:<18} {short_hash}")
    print()


def append_json_log(entry: dict[str, object]) -> None:
    """Append a single authentication event entry to log.json."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    logs: list[dict[str, object]] = []
    if LOG_JSON_PATH.exists():
        try:
            with LOG_JSON_PATH.open("r", encoding="utf-8") as log_file:
                loaded = json.load(log_file)
                if isinstance(loaded, list):
                    logs = loaded
        except json.JSONDecodeError:
            logs = []

    logs.append(entry)
    with LOG_JSON_PATH.open("w", encoding="utf-8") as log_file:
        json.dump(logs, log_file, ensure_ascii=False, indent=2)


def log_event(func):
    """Decorator that logs each login attempt to labs/lab01/data/log.json."""

    @wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "")
        safe_args = [args[0], "***"] if len(args) >= 2 else list(args)
        safe_kwargs = {k: ("***" if k == "password" else v) for k, v in kwargs.items()}
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        result_label = "failure"
        try:
            success = func(*args, **kwargs)
            result_label = "success" if success else "failure"
            return success
        finally:
            entry = {
                "event": func.__name__,
                "user": username,
                "result": result_label,
                "timestamp": timestamp,
                "args": safe_args,
                "kwargs": safe_kwargs,
            }
            try:
                append_json_log(entry)
            except (PermissionError, OSError) as err:
                print(f"[LOG ERROR] Не вдалося записати лог: {err}")

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Authenticate a user against users_db using salted hash."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми.")

    try:
        candidate_hash = generate_hash(password, salt=PERSONAL_SALT)
    except ValidationError:
        return False

    for stored_user, stored_hash in users_db:
        if stored_user == username and stored_hash == candidate_hash:
            return True
    return False


def main() -> None:
    """Run user registration, CSV loading, and login tests."""
    global users_db

    print("=" * 72)
    print("ЗАВДАННЯ 3: ХЕШУВАННЯ, CSV-БАЗА ТА JSON-ЛОГУВАННЯ")
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME}")
    print(
        f"Варіант: {VARIANT_NUMBER} | Алгоритм: {HASH_ALGORITHM} | "
        f"Сіль: {PERSONAL_SALT}"
    )
    print("=" * 72)

    try:
        create_users(USERS_TO_REGISTER)
        print(f"Успішно зареєстровано {len(USERS_TO_REGISTER)} користувачів.")
        users_db = load_users_db()
        print_users_table(users_db)
    except (
        OSError,
        FileNotFoundError,
        PermissionError,
        ValidationError,
        ValueError,
    ) as err:
        print(f"[ПОМИЛКА БАЗИ] {err}")
        return

    print("Тестування автентифікації:")
    print("-" * 72)
    test_cases = [
        ("ciso_office", "ExecSecure#2026!"),
        ("ciso_office", "WrongPassword#2026"),
        ("ghost_user", "ExecSecure#2026!"),
        ("threat_hunter", "short"),
        ("", "ExecSecure#2026!"),
    ]

    for uname, pwd in test_cases:
        try:
            ok = login(uname, pwd)
            status = "SUCCESS" if ok else "FAILURE"
            print(f"login(user={uname!r}) -> {status}")
        except (
            OSError,
            FileNotFoundError,
            PermissionError,
            ValidationError,
            ValueError,
        ) as err:
            print(f"login(user={uname!r}) -> EXCEPTION: {err}")

    print("\nПеревірка ValidationError у generate_hash:")
    try:
        generate_hash("short123", salt=PERSONAL_SALT)
    except (ValidationError, ValueError) as err:
        print(f"Очікуваний виняток перехоплено: {err}")

    print(f"\nЖурнал подій збережено у: {LOG_JSON_PATH}")


if __name__ == "__main__":
    main()
