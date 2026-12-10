"""Domain errors rendered through one JSON envelope."""

from __future__ import annotations

from typing import Any


class ApiError(Exception):
    status_code = 500
    default_code = "internal_error"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.details = details or {}
        if status_code is not None:
            self.status_code = status_code


class Unauthenticated(ApiError):
    status_code = 401
    default_code = "unauthenticated"


class Forbidden(ApiError):
    status_code = 403
    default_code = "permission_denied"


class NotFound(ApiError):
    status_code = 404
    default_code = "not_found"


class Conflict(ApiError):
    status_code = 409
    default_code = "conflict"


class Unprocessable(ApiError):
    status_code = 422
    default_code = "validation_failed"
