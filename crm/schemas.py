"""Request models for the interaction API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

InteractionKind = Literal["call", "visit", "meeting", "email", "wechat", "other"]


class InteractionCreate(BaseModel):
    contact_id: uuid.UUID
    site_id: uuid.UUID
    kind: InteractionKind
    subject: str = Field(min_length=1, max_length=200)
    minutes: str = Field(default="", max_length=20000)
    occurred_at: datetime | None = None


class InteractionUpdate(BaseModel):
    contact_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    kind: InteractionKind | None = None
    subject: str | None = Field(default=None, min_length=1, max_length=200)
    minutes: str | None = Field(default=None, max_length=20000)
    occurred_at: datetime | None = None


class BulkInteractionItem(BaseModel):
    contact_id: uuid.UUID
    site_id: uuid.UUID
    owner_user_id: uuid.UUID
    kind: InteractionKind
    subject: str = Field(min_length=1, max_length=200)
    minutes: str = Field(default="", max_length=20000)
    occurred_at: datetime | None = None


class BulkInteractionRequest(BaseModel):
    items: list[BulkInteractionItem] = Field(min_length=1)


class MergeRequest(BaseModel):
    target_id: uuid.UUID
    source_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
