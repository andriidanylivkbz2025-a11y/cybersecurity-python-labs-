"""API endpoints for managing authentication event records."""

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response
from fastapi import status as http_status

from labs.lab03 import repository
from labs.lab03.config import (
    BULK_MAX_ITEMS,
    BULK_MIN_ITEMS,
    DEFAULT_LIMIT,
    MAX_LIMIT,
    MIN_LIMIT,
    RECORD_TITLE_MAX_LEN,
    VALUE_MIN,
    StatusType,
)
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Records"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список записів із фільтрами",
    description=(
        "Повертає записи спостережень за автентифікацією з підтримкою "
        "комбінованих фільтрів (AND), пошуку підрядка в title та пагінації."
    ),
)
def get_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, description="Фільтр за id категорії (int > 0)."),
    ] = None,
    status: Annotated[
        StatusType | None,
        Query(description="Фільтр за статусом: new, in_progress або done."),
    ] = None,
    min_value: Annotated[
        int | None,
        Query(
            ge=VALUE_MIN,
            description="Мінімальна кількість подій (value >= min_value).",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=RECORD_TITLE_MAX_LEN,
            description=("Буквальний підрядок у title (з урахуванням регістру)."),
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(
            ge=MIN_LIMIT,
            le=MAX_LIMIT,
            description="Максимальна кількість записів на сторінці (1..100).",
        ),
    ] = DEFAULT_LIMIT,
    offset: Annotated[
        int,
        Query(ge=0, description="Кількість пропущених записів (>= 0)."),
    ] = 0,
) -> list[RecordRead]:
    """List records with optional filters and pagination."""
    try:
        return repository.list_records(
            category_id=category_id,
            status=status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=http_status.HTTP_201_CREATED,
    summary="Пакетно створити записи в одній транзакції",
    description=(
        "Приймає масив від 1 до 100 об'єктів RecordCreate. У разі будь-якої "
        "помилки (неіснуюча категорія або дублікат code) скасовує весь пакет."
    ),
    responses={
        404: {"description": ("Один із записів посилається на неіснуючу категорію.")},
        409: {"description": "Дублікат code у базі або всередині пакета."},
    },
)
def post_records_bulk(
    payload: Annotated[
        list[RecordCreate],
        Body(
            min_length=BULK_MIN_ITEMS,
            max_length=BULK_MAX_ITEMS,
            description="Масив записів для атомарного додавання (1..100).",
        ),
    ],
) -> list[RecordRead]:
    """Create multiple records atomically in a single SQLite transaction."""
    try:
        return repository.create_records_bulk(payload)
    except repository.NotFoundError as err:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(err),
        ) from err
    except repository.ConflictError as err:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис за id",
    description="Повертає запис разом із назвою категорії.",
    responses={
        404: {"description": "Запис не знайдено."},
    },
)
def get_record(
    record_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор запису."),
    ],
) -> RecordRead:
    """Return a single record by id."""
    try:
        return repository.get_record_by_id(record_id)
    except repository.NotFoundError as err:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.post(
    "",
    response_model=RecordRead,
    status_code=http_status.HTTP_201_CREATED,
    summary="Створити новий запис",
    description=("Створює запис спостереження та повертає його з id і category_name."),
    responses={
        404: {"description": "Вказану категорію не знайдено."},
        409: {"description": "Запис із таким code вже існує."},
    },
)
def post_record(payload: RecordCreate) -> RecordRead:
    """Create a single record."""
    try:
        return repository.create_record(payload)
    except repository.NotFoundError as err:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(err),
        ) from err
    except repository.ConflictError as err:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю оновити запис",
    description="Замінює всі 5 змінюваних полів наявного запису без зміни id.",
    responses={
        404: {"description": "Запис або вказану категорію не знайдено."},
        409: {"description": "Запис із таким code вже існує."},
    },
)
def put_record(
    record_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор запису."),
    ],
    payload: RecordReplace,
) -> RecordRead:
    """Replace all mutable fields of an existing record."""
    try:
        return repository.replace_record(record_id, payload)
    except repository.NotFoundError as err:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(err),
        ) from err
    except repository.ConflictError as err:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.delete(
    "/{record_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    description="Видаляє запис за id і повертає 204 без тіла відповіді.",
    responses={
        404: {"description": "Запис не знайдено."},
    },
)
def remove_record(
    record_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор запису."),
    ],
) -> Response:
    """Delete a record by id."""
    try:
        repository.delete_record(record_id)
    except repository.NotFoundError as err:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)
