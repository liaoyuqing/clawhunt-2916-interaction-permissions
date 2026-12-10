"""Stable constants for the interaction module."""

from __future__ import annotations

DB_SCHEMA = "crm_int"

INTERACTION_KINDS = ("call", "visit", "meeting", "email", "wechat", "other")

API_PREFIX = "/api/v1/interactions"

#: Error codes are part of the API contract and are asserted by tests.
ERR_UNAUTHENTICATED = "unauthenticated"
ERR_PERMISSION_DENIED = "permission_denied"
ERR_OWNER_ONLY = "owner_only"
ERR_INTERACTION_NOT_FOUND = "interaction_not_found"
ERR_SITE_OUT_OF_SCOPE = "site_out_of_scope"
ERR_VALIDATION_FAILED = "validation_failed"
ERR_SERVICE_ONLY = "service_only"
ERR_BULK_LIMIT = "bulk_limit_exceeded"
