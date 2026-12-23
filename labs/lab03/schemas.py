"""Pydantic v2 request and response models for Variant 4."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from labs.lab03.config import (
    CATEGORY_NAME_MAX_LEN,
    CATEGORY_NAME_MIN_LEN,
    RECORD_CODE_MAX_LEN,
    RECORD_CODE_MIN_LEN,
    RECORD_TITLE_MAX_LEN,
    RECORD_TITLE_MIN_LEN,
    VALUE_MIN,
    StatusType,
)


class PingResponse(BaseModel):
    """Health-check response model."""

    status: Literal["ok"]


class StudentRead(BaseModel):
    """Student metadata returned by GET /student."""

    student_name: str
    group_name: str
    variant_number: int


class CategoryCreate(BaseModel):
    """Input model for creating a category."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(
        min_length=CATEGORY_NAME_MIN_LEN,
        max_length=CATEGORY_NAME_MAX_LEN,
        description="Унікальна назва категорії подій автентифікації.",
        examples=["failed_login"],
    )


class CategorySeed(CategoryCreate):
    """Input model for seeding a category with an explicit positive id."""

    id: StrictInt = Field(gt=0)


class CategoryRead(BaseModel):
    """Output model representing a category."""

    id: int = Field(gt=0)
    name: str


class RecordCreate(BaseModel):
    """Input model for creating an authentication event record."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    code: str = Field(
        min_length=RECORD_CODE_MIN_LEN,
        max_length=RECORD_CODE_MAX_LEN,
        description="Унікальний код запису спостереження.",
        examples=["V04-TEST"],
    )
    title: str = Field(
        min_length=RECORD_TITLE_MIN_LEN,
        max_length=RECORD_TITLE_MAX_LEN,
        description="Назва інтервалу спостереження.",
        examples=["Інтервал автентифікації 09"],
    )
    category_id: StrictInt = Field(
        gt=0,
        description="Ідентифікатор існуючої категорії.",
        examples=[1],
    )
    value: StrictInt = Field(
        ge=VALUE_MIN,
        description="Кількість подій автентифікації (events, ціле >= 0).",
        examples=[25],
    )
    status: StatusType = Field(
        description="Стан перевірки спостереження.",
        examples=["new"],
    )


class RecordReplace(RecordCreate):
    """Input model for full PUT replacement of mutable record fields."""


class RecordRead(RecordCreate):
    """Output model representing a record with its category name."""

    id: int = Field(gt=0)
    category_name: str


class SeedPayload(BaseModel):
    """Validation schema for labs/lab03/data/seed.json."""

    model_config = ConfigDict(extra="forbid")

    categories: list[CategorySeed] = Field(min_length=1)
    records: list[RecordCreate] = Field(min_length=1)
