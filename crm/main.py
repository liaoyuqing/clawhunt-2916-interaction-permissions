"""FastAPI application for the interaction permission module."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text

from crm.api.routes_interactions import router
from crm.config import get_settings
from crm.db import get_engine
from crm.errors import ApiError
from crm.security.permissions import ALL_PERMISSIONS

REQUEST_ID_HEADER = "X-Request-Id"


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Validate identity configuration before serving any request.

    A production process configured with the header-only development mode must
    fail at startup instead of silently trusting caller-supplied X-User-* headers.
    """

    get_settings()
    yield


def _error_body(
    code: str, message: str, details: dict[str, Any] | None, request_id: str
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details or {},
            "request_id": request_id,
        }
    }


def create_app() -> FastAPI:
    app = FastAPI(
        title="CRM interaction permissions (synthetic fixture)",
        version="1.0.0",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def request_id_middleware(request: Request, call_next):
        request_id = request.headers.get(REQUEST_ID_HEADER) or uuid.uuid4().hex
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers[REQUEST_ID_HEADER] = request_id
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
        request_id = getattr(request.state, "request_id", uuid.uuid4().hex)
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_body(exc.code, exc.message, exc.details, request_id),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", uuid.uuid4().hex)
        errors = [
            {
                "loc": list(error.get("loc", ())),
                "msg": error.get("msg", "invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=_error_body("validation_failed", "request validation failed", {"errors": errors}, request_id),
        )

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        try:
            with get_engine().connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception as exc:  # pragma: no cover - only on a broken database
            return JSONResponse(
                status_code=503,
                content={"status": "unavailable", "database": str(type(exc).__name__)},
            )
        return JSONResponse(content={"status": "ok", "database": "ok"})

    @app.get("/api/v1/meta")
    def meta() -> dict[str, Any]:
        return {
            "module": "crm.interaction",
            "permissions": sorted(permission.value for permission in ALL_PERMISSIONS),
        }

    app.include_router(router)
    return app


app = create_app()
