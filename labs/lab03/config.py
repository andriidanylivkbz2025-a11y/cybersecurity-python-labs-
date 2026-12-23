"""Domain configuration and validation constants for Variant 4."""

from typing import Literal

APP_TITLE = "Authentication Events Monitoring API (Variant 4)"
APP_VERSION = "1.0.0"
DOMAIN_NAME = "Облік подій автентифікації"
DOMAIN_DESCRIPTION = (
    "Веб-API сервісу збереження підсумків спостереження за автентифікацією "
    "(Варіант 4). Один запис описує кількість подій певного типу за "
    "навчальний інтервал; поле status визначає стан перевірки спостереження. "
    "Одиниця вимірювання value: events (ціле невід'ємне число, поріг: 20)."
)

VALUE_UNIT = "events"
ALERT_THRESHOLD = 20
VALUE_MIN = 0

CATEGORY_NAME_MIN_LEN = 2
CATEGORY_NAME_MAX_LEN = 40
RECORD_CODE_MIN_LEN = 3
RECORD_CODE_MAX_LEN = 40
RECORD_TITLE_MIN_LEN = 3
RECORD_TITLE_MAX_LEN = 120

DEFAULT_LIMIT = 20
MIN_LIMIT = 1
MAX_LIMIT = 100
BULK_MIN_ITEMS = 1
BULK_MAX_ITEMS = 100

StatusType = Literal["new", "in_progress", "done"]
ALLOWED_STATUSES: tuple[str, ...] = ("new", "in_progress", "done")
