"""API endpoints for managing authentication event categories."""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Отримати список категорій",
    description=("Повертає всі категорії подій автентифікації за зростанням id."),
)
def get_categories() -> list[CategoryRead]:
    """Return all categories ordered by ascending id."""
    try:
        return repository.list_categories()
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    description="Створює нову унікальну категорію подій автентифікації.",
    responses={
        409: {"description": "Категорія з такою назвою вже існує."},
    },
)
def post_category(payload: CategoryCreate) -> CategoryRead:
    """Create a new category."""
    try:
        return repository.create_category(payload)
    except repository.ConflictError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    description="Видаляє категорію за id, якщо вона не містить записів.",
    responses={
        404: {"description": "Категорію не знайдено."},
        409: {"description": "Категорія містить пов'язані записи."},
    },
)
def remove_category(
    category_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор категорії."),
    ],
) -> Response:
    """Delete an empty category by id."""
    try:
        repository.delete_category(category_id)
    except repository.NotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err),
        ) from err
    except repository.ConflictError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(err),
        ) from err
    except repository.DatabaseOperationError as err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err),
        ) from err
    return Response(status_code=status.HTTP_204_NO_CONTENT)
