"""Experimental single-target HTTPS JSON reader for explicit management resources.

No discovery, redirects, proxy, fallback, configuration actions, or vendor
capability inference. The caller must authorize the destination and approve
the API resources, and use a server-side read-only account.
"""
from __future__ import annotations

import http.client
import json
import re
import ssl
from collections.abc import Mapping, Sequence
from contextlib import suppress
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from pathlib import Path
from types import MappingProxyType

from nettwin.collect.transport import ReadResult, ReadStatus, TransportKind

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_RESOURCE = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_BEARER = re.compile(r"[A-Za-z0-9._~+/-]+=*")


def _authorized_host(host: str, allowed_cidrs: Sequence[str]) -> str:
    """Require one literal IP inside an explicitly approved address scope."""
    try:
        if "%" in host:
            raise ValueError
        address = ip_address(host)
        networks = [ip_network(item, strict=True) for item in allowed_cidrs]
    except (ValueError, TypeError):
        raise ValueError("invalid management IP or authorized scope") from None
    if address.is_unspecified or address.is_multicast or not any(
        address.version == network.version and address in network for network in networks
    ):
        raise ValueError("management IP not in authorized scope")
    return str(address)


def _approved_paths(resources: Mapping[str, str]) -> Mapping[str, str]:
    if not resources or len(resources) > 64:
        raise ValueError("one to 64 approved resources required")
    approved = {}
    for resource_id, path in resources.items():
        if not isinstance(resource_id, str) or not _RESOURCE.fullmatch(resource_id):
            raise ValueError("invalid resource identifier")
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 1024:
            raise ValueError("invalid approved resource path")
        segments = path[1:].split("/")
        if any(segment in {".", ".."} or not _SEGMENT.fullmatch(segment) for segment in segments):
            raise ValueError("invalid approved resource path")
        approved[resource_id] = path
    return MappingProxyType(approved)


def _reject_constant(_value: str) -> None:
    raise ValueError("nonfinite JSON value")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous JSON object")
        result[key] = value
    return result


class RestTransport:
    """A fixed HTTPS endpoint; only explicitly registered GET resources are read.

    The default trust store (or an operator-provided CA bundle) verifies the
    certificate and IP identity. A bearer token is optional and is never placed
    in the URL or returned result. No insecure TLS option is provided.
    """

    def __init__(
        self,
        *,
        host: str,
        allowed_cidrs: Sequence[str],
        resources: Mapping[str, str],
        port: int = 443,
        bearer_token: str | None = None,
        ca_file: Path | None = None,
        timeout: float = 10.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._host = _authorized_host(host, allowed_cidrs)
        self._resources = _approved_paths(resources)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid HTTPS port")
        if (
            type(timeout) not in (int, float)
            or not 0 < timeout <= 60
        ):
            raise ValueError("invalid operation timeout")
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES
        ):
            raise ValueError("invalid response size limit")
        if bearer_token is not None and (
            not isinstance(bearer_token, str) or len(bearer_token) > 8192
            or not _BEARER.fullmatch(bearer_token)
        ):
            raise ValueError("invalid bearer token")
        try:
            self._tls = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        except (OSError, ValueError):
            raise ValueError("TLS trust store initialization failed") from None
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self._port = port
        self._token = bearer_token
        self._timeout = timeout
        self._limit = max_response_bytes

    def read(self, resource_id: str) -> ReadResult:
        """Return private bounded response bytes only for a valid JSON success."""
        started = datetime.now(UTC)
        path = self._resources.get(resource_id) if isinstance(resource_id, str) else None

        def result(
            status: ReadStatus, *, body: bytes | None = None,
            media_type: str | None = None, http_status: int | None = None,
        ) -> ReadResult:
            return ReadResult(
                transport=TransportKind.REST_HTTPS,
                resource_id=resource_id if path is not None else None,
                status=status,
                started_at=started,
                finished_at=datetime.now(UTC),
                body=body,
                media_type=media_type,
                http_status=http_status,
            )

        if path is None:
            return result(ReadStatus.UNSUPPORTED)

        connection = None
        response = None
        try:
            headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
            if self._token is not None:
                headers["Authorization"] = f"Bearer {self._token}"
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=self._timeout, context=self._tls,
            )
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            status = response.status
            if status in {401, 403}:
                return result(ReadStatus.AUTH_FAILED, http_status=status)
            if status != 200:
                return result(ReadStatus.HTTP_FAILED, http_status=status)
            media = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
            encoding = response.getheader("Content-Encoding", "identity").strip().lower()
            if encoding != "identity" or not (
                media == "application/json"
                or re.fullmatch(r"application/[a-z0-9!#$&^_.+-]+[+]json", media)
            ):
                return result(ReadStatus.INVALID_RESPONSE, http_status=status)
            declared = response.getheader("Content-Length")
            transfer = response.getheader("Transfer-Encoding")
            if transfer is not None and (
                declared is not None or transfer.strip().lower() != "chunked"
            ):
                return result(ReadStatus.INVALID_RESPONSE, http_status=status)
            if declared is not None:
                if not declared.isascii() or not declared.isdecimal():
                    return result(ReadStatus.INVALID_RESPONSE, http_status=status)
                # Compare decimal digits before integer conversion of untrusted data.
                digits = declared.lstrip("0") or "0"
                if len(digits) > len(str(self._limit)) or int(digits) > self._limit:
                    return result(ReadStatus.TOO_LARGE, http_status=status)
            body = response.read(self._limit + 1)
            if len(body) > self._limit:
                return result(ReadStatus.TOO_LARGE, http_status=status)
            if declared is not None and len(body) != int(digits):
                return result(ReadStatus.INVALID_RESPONSE, http_status=status)
            try:
                json.loads(
                    body.decode("utf-8"),
                    parse_constant=_reject_constant,
                    object_pairs_hook=_unique_pairs,
                )
            except (ValueError, RecursionError):
                return result(ReadStatus.INVALID_RESPONSE, http_status=status)
            return result(ReadStatus.OK, body=body, media_type=media, http_status=status)
        except ssl.SSLError:
            return result(ReadStatus.TLS_FAILED)
        except TimeoutError:
            return result(ReadStatus.TIMEOUT)
        except http.client.HTTPException:
            return result(ReadStatus.INVALID_RESPONSE)
        except OSError:
            return result(ReadStatus.CONNECTION_FAILED)
        finally:
            if response is not None:
                with suppress(OSError):
                    response.close()
            if connection is not None:
                with suppress(OSError):
                    connection.close()
