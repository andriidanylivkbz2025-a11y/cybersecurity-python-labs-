"""Task 1: OOP model of users, admins, sessions, and audit logging."""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 120_000
SALT_LENGTH_BYTES = 16
SESSION_TIMEOUT_SEC = 900

# Simplified email rule from lab specification:
# - local part starts with a Latin letter, 3..64 chars of [A-Za-z0-9_]
# - domain contains at least one dot
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]{2,63}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,}$"
)


class User:
    """Represent a system user with securely hashed password credentials."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        """Initialize user attributes and securely hash the password."""
        if not isinstance(username, str) or not username.strip():
            raise ValueError("Ім'я користувача не може бути порожнім.")
        if not isinstance(role, str) or not role.strip():
            raise ValueError("Роль користувача не може бути порожньою.")
        if not isinstance(active, bool):
            raise TypeError("Параметр active має бути типу bool.")

        self.username: str = username.strip()
        self._email: str = ""
        self.email = email
        self.role: str = role.strip()
        self.active: bool = active
        self.__password_salt: bytes = b""
        self.__password_hash: bytes = b""
        self.set_password(password)

    @property
    def email(self) -> str:
        """Return the validated email address of the user."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Validate and set the user's email address."""
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(
                f"Некоректний формат email: {value!r}. "
                "Очікується 3-64 символи [A-Za-z0-9_] з початкової літери "
                "та домен із крапкою."
            )
        self._email = value

    def set_password(self, password: str) -> None:
        """Hash password with PBKDF2-HMAC-SHA256 and a random salt."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком.")
        salt = os.urandom(SALT_LENGTH_BYTES)
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = digest

    def check_password(self, password: str) -> bool:
        """Verify plaintext password using constant-time digest comparison."""
        if not isinstance(password, str) or not password:
            return False
        if not self.__password_salt or not self.__password_hash:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(self.__password_hash, candidate)

    def deactivate(self) -> None:
        """Deactivate the user account."""
        self.active = False

    def __str__(self) -> str:
        """Return a safe string summary without exposing secrets."""
        status = "active" if self.active else "inactive"
        return (
            f"User(username={self.username!r}, email={self.email!r}, "
            f"role={self.role!r}, status={status})"
        )


class Admin(User):
    """Administrator user extending User with granular permissions."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: list[str] | set[str] | None = None,
        role: str = "admin",
        active: bool = True,
    ) -> None:
        """Initialize an Admin instance with an isolated permissions set."""
        super().__init__(
            username=username,
            email=email,
            password=password,
            role=role,
            active=active,
        )
        self.permissions: set[str] = (
            set(permissions) if permissions is not None else set()
        )

    def grant_permission(self, permission: str) -> None:
        """Grant a named permission to the administrator."""
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("Назва дозволу має бути непорожнім рядком.")
        self.permissions.add(permission.strip())

    def revoke_permission(self, permission: str) -> None:
        """Revoke a named permission from the administrator."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Check whether the administrator holds the given permission."""
        return permission in self.permissions

    def __str__(self) -> str:
        """Return administrator summary including sorted permissions."""
        perms = ", ".join(sorted(self.permissions)) or "none"
        status = "active" if self.active else "inactive"
        return (
            f"Admin(username={self.username!r}, email={self.email!r}, "
            f"role={self.role!r}, status={status}, permissions=[{perms}])"
        )


class Session:
    """Represent an authenticated user session tracked in UTC."""

    def __init__(
        self,
        ip: str,
        login_time: datetime | None = None,
        last_activity: datetime | None = None,
    ) -> None:
        """Create a session with UTC timestamps."""
        if not isinstance(ip, str) or not ip.strip():
            raise ValueError("IP-адреса сеансу не може бути порожньою.")
        now_utc = datetime.now(UTC)
        self.ip: str = ip.strip()
        self.login_time: datetime = login_time or now_utc
        self.last_activity: datetime = last_activity or self.login_time

    def touch(self) -> None:
        """Refresh last_activity timestamp to current UTC time."""
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        """Return True if elapsed idle time is within timeout_sec."""
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, int)
            or timeout_sec <= 0
        ):
            raise ValueError("timeout_sec має бути додатним цілим числом.")
        elapsed = datetime.now(UTC) - self.last_activity
        return elapsed < timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        """Return concise session summary."""
        return (
            f"Session(ip={self.ip!r}, "
            f"login_time={self.login_time.isoformat(timespec='seconds')}, "
            f"last_activity="
            f"{self.last_activity.isoformat(timespec='seconds')})"
        )


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable audit log record."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """In-memory security audit log storing UTC AuditEntry items."""

    def __init__(self) -> None:
        """Initialize an empty audit log."""
        self.entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> AuditEntry:
        """Record an authentication or session event in UTC."""
        entry = AuditEntry(
            timestamp=datetime.now(UTC),
            username=username,
            action=action,
        )
        self.entries.append(entry)
        return entry

    def show_all(self) -> None:
        """Print all recorded audit entries in chronological order."""
        print("Журнал аудиту (AuditLog):")
        print("-" * 72)
        if not self.entries:
            print("(записів немає)")
            return
        for idx, entry in enumerate(self.entries, start=1):
            ts_str = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(
                f"{idx:<3} [{ts_str}] user={entry.username:<16} action={entry.action}"
            )


class UserAccount:
    """Compose User, Session, and AuditLog into an account controller."""

    SESSION_TIMEOUT_SEC = SESSION_TIMEOUT_SEC

    def __init__(
        self,
        user: User,
        audit_log: AuditLog | None = None,
        session: Session | None = None,
    ) -> None:
        """Initialize account with User and optional AuditLog / Session."""
        if not isinstance(user, User):
            raise TypeError("user має бути екземпляром User.")
        if audit_log is not None and not isinstance(audit_log, AuditLog):
            raise TypeError("audit_log має бути екземпляром AuditLog.")
        if session is not None and not isinstance(session, Session):
            raise TypeError("session має бути екземпляром Session або None.")

        self.user: User = user
        self.audit_log: AuditLog = audit_log if audit_log is not None else AuditLog()
        self.session: Session | None = session

    def login(self, username: str, password: str, ip: str) -> bool:
        """Authenticate credentials, create session on success, and log."""
        if (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        ):
            self.session = Session(ip=ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True

        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self) -> bool:
        """Check whether an active non-expired session exists."""
        if self.session is None:
            return False
        return self.session.is_active(self.SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        """Terminate active session and record logout event."""
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str) -> User | Session | AuditLog | None:
        """Provide controlled dictionary-like read access to attributes."""
        if key == "user":
            return self.user
        if key == "session":
            return self.session
        if key == "audit_log":
            return self.audit_log
        raise KeyError(f"Ключ {key!r} не підтримується або заборонений.")

    def __setitem__(self, key: str, value: object) -> None:
        """Provide controlled dictionary-like write access with type checks."""
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Значення для 'user' має бути типу User.")
            self.user = value
            return
        if key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("Значення для 'session' має бути Session або None.")
            self.session = value
            return
        if key == "audit_log":
            if not isinstance(value, AuditLog):
                raise TypeError("Значення для 'audit_log' має бути типу AuditLog.")
            self.audit_log = value
            return
        raise KeyError(f"Ключ {key!r} не підтримується або заборонений.")


def run_demo() -> None:
    """Demonstrate Task 1 OOP classes, validation, sessions, and audit log."""
    from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

    print("=" * 72)
    print("ЛАБОРАТОРНА РОБОТА №2 — ЗАВДАННЯ 1: ООП-МОДЕЛЬ ОБЛІКОВОГО ЗАПИСУ")
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("=" * 72)

    # 1. Create User and UserAccount
    user = User(
        username="andrii_sec",
        email="andrii_sec@lpnu.ua",
        password="StrongPassword#2026!",
        role="analyst",
    )
    account = UserAccount(user=user)
    print(f"\n1. Створено користувача: {account['user']}")

    # 2. Failed login and successful login
    print("\n2. Перевірка автентифікації (невдалий та успішний вхід):")
    bad_ok = account.login("andrii_sec", "WrongPass123", "192.0.2.10")
    print(
        f"   Вхід із хибним паролем -> {bad_ok}, "
        f"is_authenticated={account.is_authenticated()}"
    )

    good_ok = account.login("andrii_sec", "StrongPassword#2026!", "192.0.2.10")
    print(
        f"   Вхід із вірним паролем -> {good_ok}, "
        f"is_authenticated={account.is_authenticated()}"
    )
    print(f"   Активний сеанс: {account['session']}")

    # 3. Email @property validation
    print("\n3. Зміна email через @property із валідацією:")
    user.email = "andrii_danyliv2026@security.lpnu.ua"
    print(f"   Новий валідний email: {user.email}")
    for invalid_email in ("ab@lpnu.ua", "9user@lpnu.ua", "user@localhost"):
        try:
            user.email = invalid_email
        except ValueError as err:
            print(f"   Очікувана помилка для {invalid_email!r}: {err}")

    # 4. Admin inheritance and permissions
    print("\n4. Наслідування Admin(User) та керування правами:")
    admin = Admin(
        username="ciso_admin",
        email="ciso_admin@lpnu.ua",
        password="AdminSecret!2026#",
        permissions=["view_logs", "manage_users"],
    )
    admin.grant_permission("block_ip")
    admin.revoke_permission("manage_users")
    print(f"   {admin}")
    print(f"   has_permission('block_ip') = {admin.has_permission('block_ip')}")
    print(f"   has_permission('manage_users') = {admin.has_permission('manage_users')}")

    # 5. Special methods __getitem__ / __setitem__ protection
    print("\n5. Перевірка __getitem__ / __setitem__ та захисту секретів:")
    try:
        _ = account["__password_hash"]
    except KeyError as err:
        print(f"   Спроба доступу до __password_hash -> KeyError: {err}")
    try:
        account["session"] = "not-a-session"
    except TypeError as err:
        print(f"   Спроба запису хибного типу -> TypeError: {err}")

    # 6. Session timeout simulation
    print("\n6. Перевірка завершення сеансу за таймаутом (900 сек):")
    if account.session is not None:
        expired_time = datetime.now(UTC) - timedelta(
            seconds=account.SESSION_TIMEOUT_SEC + 60
        )
        account.session.last_activity = expired_time
    print(f"   Після простою 960 сек -> is_authenticated={account.is_authenticated()}")

    # 7. Re-login, logout, and deactivation
    print("\n7. Повторний вхід, вихід (logout) та деактивація користувача:")
    account.login("andrii_sec", "StrongPassword#2026!", "198.51.100.20")
    print(f"   Повторний вхід -> is_authenticated={account.is_authenticated()}")
    account.logout()
    print(f"   Після logout() -> is_authenticated={account.is_authenticated()}")
    user.deactivate()
    deactivated_ok = account.login(
        "andrii_sec", "StrongPassword#2026!", "198.51.100.20"
    )
    print(f"   Вхід після deactivate() -> {deactivated_ok} ({user})")

    # 8. Show full AuditLog
    print("\n8. Підсумковий журнал подій:")
    account.audit_log.show_all()
