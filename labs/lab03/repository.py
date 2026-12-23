"""Data-access layer with parameterized SQLite queries and transactions."""

import logging
import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.config import DEFAULT_LIMIT
from labs.lab03.database import get_connection
from labs.lab03.schemas import (
    CategoryCreate,
    CategoryRead,
    RecordCreate,
    RecordRead,
    RecordReplace,
)

logger = logging.getLogger(__name__)

RECORD_SELECT_JOIN = """
    SELECT
        r.id,
        r.code,
        r.title,
        r.category_id,
        c.name AS category_name,
        r.value,
        r.status
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""


class RepositoryError(Exception):
    """Base exception for repository errors."""


class NotFoundError(RepositoryError):
    """Raised when a requested record or category does not exist."""


class ConflictError(RepositoryError):
    """Raised on UNIQUE or ON DELETE RESTRICT constraint violations."""


class DatabaseOperationError(RepositoryError):
    """Raised on unexpected SQLite operational errors."""


def _row_to_category(row: sqlite3.Row) -> CategoryRead:
    """Convert a SQLite row into a CategoryRead model."""
    return CategoryRead(id=row["id"], name=row["name"])


def _row_to_record(row: sqlite3.Row) -> RecordRead:
    """Convert a joined SQLite row into a RecordRead model."""
    return RecordRead(
        id=row["id"],
        code=row["code"],
        title=row["title"],
        category_id=row["category_id"],
        category_name=row["category_name"],
        value=row["value"],
        status=row["status"],
    )


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    """Check whether a category with the given id exists."""
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def _fetch_record_by_id(
    connection: sqlite3.Connection, record_id: int
) -> RecordRead | None:
    """Fetch a single joined record by id using an open connection."""
    row = connection.execute(
        f"{RECORD_SELECT_JOIN} WHERE r.id = ?",
        (record_id,),
    ).fetchone()
    return _row_to_record(row) if row is not None else None


def list_categories() -> list[CategoryRead]:
    """Return all categories ordered by ascending id."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT id, name FROM categories ORDER BY id ASC"
            ).fetchall()
            return [_row_to_category(row) for row in rows]
    except sqlite3.Error as err:
        logger.exception("Failed to list categories.")
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def create_category(payload: CategoryCreate) -> CategoryRead:
    """Insert a new category and return it."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            try:
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO categories (name) VALUES (?)",
                        (payload.name,),
                    )
                    new_id = cursor.lastrowid
                    row = connection.execute(
                        "SELECT id, name FROM categories WHERE id = ?",
                        (new_id,),
                    ).fetchone()
            except sqlite3.IntegrityError as err:
                logger.warning("Category conflict for name=%r.", payload.name)
                raise ConflictError("Категорія з такою назвою вже існує.") from err
            if row is None:
                raise DatabaseOperationError("Не вдалося прочитати створену категорію.")
            return _row_to_category(row)
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Failed to create category.")
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def delete_category(category_id: int) -> None:
    """Delete an empty category; raise 404 if missing or 409 if non-empty."""
    try:
        with closing(get_connection()) as connection:
            try:
                with connection:
                    if not _category_exists(connection, category_id):
                        raise NotFoundError("Категорію не знайдено.")
                    connection.execute(
                        "DELETE FROM categories WHERE id = ?",
                        (category_id,),
                    )
            except sqlite3.IntegrityError as err:
                logger.warning(
                    "Attempt to delete non-empty category_id=%d.",
                    category_id,
                )
                raise ConflictError(
                    "Неможливо видалити категорію, яка містить записи."
                ) from err
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Failed to delete category_id=%d.", category_id)
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def list_records(
    *,
    category_id: int | None = None,
    status: str | None = None,
    min_value: int | None = None,
    q: str | None = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
) -> list[RecordRead]:
    """Return records matching optional AND filters with pagination."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"{RECORD_SELECT_JOIN}{where_clause} ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(query, tuple(params)).fetchall()
            return [_row_to_record(row) for row in rows]
    except sqlite3.Error as err:
        logger.exception("Failed to list records.")
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def get_record_by_id(record_id: int) -> RecordRead:
    """Return a single record by id or raise NotFoundError."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            record = _fetch_record_by_id(connection, record_id)
            if record is None:
                raise NotFoundError("Запис не знайдено.")
            return record
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Failed to get record_id=%d.", record_id)
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def create_record(payload: RecordCreate) -> RecordRead:
    """Insert a single record in a transaction and return it with JOIN."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            try:
                with connection:
                    if not _category_exists(connection, payload.category_id):
                        raise NotFoundError("Вказану категорію не знайдено.")
                    cursor = connection.execute(
                        """
                        INSERT INTO records
                            (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            payload.code,
                            payload.title,
                            payload.category_id,
                            payload.value,
                            payload.status,
                        ),
                    )
                    new_id = cursor.lastrowid
                    if new_id is None:
                        raise DatabaseOperationError(
                            "Не вдалося отримати id створеного запису."
                        )
                    record = _fetch_record_by_id(connection, new_id)
            except sqlite3.IntegrityError as err:
                logger.warning("Record conflict for code=%r.", payload.code)
                raise ConflictError("Запис із таким code вже існує.") from err
            if record is None:
                raise DatabaseOperationError("Не вдалося прочитати створений запис.")
            return record
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Failed to create record.")
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def replace_record(record_id: int, payload: RecordReplace) -> RecordRead:
    """Replace all mutable fields of an existing record without changing id."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            try:
                with connection:
                    existing = connection.execute(
                        "SELECT 1 FROM records WHERE id = ?",
                        (record_id,),
                    ).fetchone()
                    if existing is None:
                        raise NotFoundError("Запис не знайдено.")
                    if not _category_exists(connection, payload.category_id):
                        raise NotFoundError("Вказану категорію не знайдено.")
                    connection.execute(
                        """
                        UPDATE records
                        SET code = ?,
                            title = ?,
                            category_id = ?,
                            value = ?,
                            status = ?
                        WHERE id = ?
                        """,
                        (
                            payload.code,
                            payload.title,
                            payload.category_id,
                            payload.value,
                            payload.status,
                            record_id,
                        ),
                    )
                    updated = _fetch_record_by_id(connection, record_id)
            except sqlite3.IntegrityError as err:
                logger.warning(
                    "Update conflict for record_id=%d, code=%r.",
                    record_id,
                    payload.code,
                )
                raise ConflictError("Запис із таким code вже існує.") from err
            if updated is None:
                raise DatabaseOperationError("Не вдалося прочитати оновлений запис.")
            return updated
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Failed to replace record_id=%d.", record_id)
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def delete_record(record_id: int) -> None:
    """Delete a record by id or raise NotFoundError if absent."""
    try:
        with closing(get_connection()) as connection, connection:
            cursor = connection.execute(
                "DELETE FROM records WHERE id = ?",
                (record_id,),
            )
            if cursor.rowcount == 0:
                raise NotFoundError("Запис не знайдено.")
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Failed to delete record_id=%d.", record_id)
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err


def create_records_bulk(records: list[RecordCreate]) -> list[RecordRead]:
    """Insert a batch of records atomically within a single transaction."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            created: list[RecordRead] = []
            try:
                with connection:
                    for item in records:
                        if not _category_exists(connection, item.category_id):
                            raise NotFoundError(
                                f"Категорію з id={item.category_id} не знайдено."
                            )
                        cursor = connection.execute(
                            """
                            INSERT INTO records
                                (code, title, category_id, value, status)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                item.code,
                                item.title,
                                item.category_id,
                                item.value,
                                item.status,
                            ),
                        )
                        new_id = cursor.lastrowid
                        if new_id is None:
                            raise DatabaseOperationError(
                                "Не вдалося отримати id створеного запису."
                            )
                        fetched = _fetch_record_by_id(connection, new_id)
                        if fetched is None:
                            raise DatabaseOperationError(
                                "Не вдалося прочитати створений запис."
                            )
                        created.append(fetched)
            except sqlite3.IntegrityError as err:
                logger.warning("Bulk insert rolled back due to conflict.")
                raise ConflictError(
                    "Пакет скасовано: виявлено дублікат code або порушення "
                    "обмежень бази даних."
                ) from err
            return created
    except RepositoryError:
        raise
    except sqlite3.Error as err:
        logger.exception("Bulk insert failed.")
        raise DatabaseOperationError("Помилка роботи з базою даних.") from err
