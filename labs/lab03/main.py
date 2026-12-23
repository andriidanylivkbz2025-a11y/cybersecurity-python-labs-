"""FastAPI application entry point for Laboratory Work #3 (Variant 4)."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import APP_TITLE, APP_VERSION, DOMAIN_DESCRIPTION
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingResponse, StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ensure SQLite tables exist on startup without altering existing data."""
    initialize_database()
    yield


app = FastAPI(
    title=APP_TITLE,
    version=APP_VERSION,
    description=DOMAIN_DESCRIPTION,
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["Service"],
    summary="Перевірка доступності API",
)
def ping() -> PingResponse:
    """Return service availability status."""
    return PingResponse(status="ok")


@app.get(
    "/student",
    response_model=StudentRead,
    tags=["Service"],
    summary="Дані студента та варіанта",
)
def get_student() -> StudentRead:
    """Return student metadata imported from shared/student.py."""
    return StudentRead(
        student_name=STUDENT_NAME,
        group_name=GROUP_NAME,
        variant_number=VARIANT_NUMBER,
    )
