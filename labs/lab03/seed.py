"""Load and validate initial Variant 4 data from JSON into SQLite."""

import json
import logging
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from labs.lab03.database import BASE_DIR, get_connection, initialize_database
from labs.lab03.schemas import SeedPayload

logger = logging.getLogger(__name__)
SEED_PATH = BASE_DIR / "data" / "seed.json"


def load_seed_payload(seed_path: Path = SEED_PATH) -> SeedPayload:
    """Read and validate seed.json using Pydantic."""
    if not seed_path.exists():
        raise FileNotFoundError(f"Файл початкових даних не знайдено: {seed_path}")
    raw_text = seed_path.read_text(encoding="utf-8")
    raw_data = json.loads(raw_text)
    payload = SeedPayload.model_validate(raw_data)

    category_ids = {cat.id for cat in payload.categories}
    if len(category_ids) != len(payload.categories):
        raise ValueError("Початкові дані містять дублікати id категорій.")

    for record in payload.records:
        if record.category_id not in category_ids:
            raise ValueError(
                f"Запис {record.code!r} посилається на невідому категорію "
                f"id={record.category_id}."
            )
    return payload


def seed_database(seed_path: Path = SEED_PATH) -> bool:
    """Populate an empty database from seed.json in a single transaction.

    Returns True if data was inserted, or False if the database was already
    populated.
    """
    initialize_database()
    payload = load_seed_payload(seed_path)

    with closing(get_connection()) as connection:
        cat_count = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

        if cat_count > 0 or rec_count > 0:
            print(
                f"База даних уже містить записи (категорій: {cat_count}, "
                f"записів: {rec_count}). Повторне заповнення пропущено "
                "без змін."
            )
            return False

        with connection:
            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(cat.id, cat.name) for cat in payload.categories],
            )
            connection.executemany(
                """
                INSERT INTO records
                    (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        rec.code,
                        rec.title,
                        rec.category_id,
                        rec.value,
                        rec.status,
                    )
                    for rec in payload.records
                ],
            )

    print(
        f"Базу успішно заповнено: додано {len(payload.categories)} категорії "
        f"та {len(payload.records)} записів."
    )
    return True


def main() -> int:
    """CLI entry point for initial database seeding."""
    try:
        seed_database()
        return 0
    except (FileNotFoundError, json.JSONDecodeError, ValidationError) as err:
        logger.error("Invalid seed JSON: %s", err)
        print(f"Помилка початкових даних: {err}", file=sys.stderr)
        return 1
    except ValueError as err:
        logger.error("Seed validation failed: %s", err)
        print(f"Помилка перевірки початкових даних: {err}", file=sys.stderr)
        return 1
    except sqlite3.Error as err:
        logger.exception("Database error during seeding.")
        print(
            f"Помилка бази даних, усі зміни транзакції скасовано: {err}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
