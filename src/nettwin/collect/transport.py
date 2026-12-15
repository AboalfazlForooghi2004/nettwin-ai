"""Common acquisition result contract; not a vendor evidence or identity model."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class TransportKind(StrEnum):
    REST_HTTPS = "rest_https"
    DIRECT_SSH = "direct_ssh"
    VERIFIED_SSH_CHAIN = "verified_ssh_chain"


class ReadStatus(StrEnum):
    OK = "ok"
    UNSUPPORTED = "unsupported"
    AUTH_FAILED = "auth_failed"
    TLS_FAILED = "tls_failed"
    TIMEOUT = "timeout"
    CONNECTION_FAILED = "connection_failed"
    HTTP_FAILED = "http_failed"
    INVALID_RESPONSE = "invalid_response"
    TOO_LARGE = "too_large"


@dataclass(frozen=True)
class ReadResult:
    """Bounded acquisition result; body is private and not included in repr."""

    transport: TransportKind
    resource_id: str | None
    status: ReadStatus
    started_at: datetime
    finished_at: datetime
    body: bytes | None = field(default=None, repr=False)
    media_type: str | None = None
    http_status: int | None = None
    endpoint: tuple[str, int] | None = None  # requested endpoint, not an attested identity


class ReadOnlyTransport(Protocol):
    """Read an adapter-defined resource ID, not arbitrary CLI or URL input."""

    def read(self, resource_id: str) -> ReadResult:
        ...
