"""Explicit, single-device HTTPS acquisition orchestration for known profiles.

The existing HTTPS transport owns authorization, TLS and request dispatch.
This module only sequences its existing approved reads and passes the results
through the selected vendor evidence adapter. No discovery, probing, retry,
credential selection, alternate endpoint or transport fallback is performed.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum

from nettwin.collect.cisco_restconf import CISCO_RESTCONF_RESOURCES, from_cisco_restconf
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.fortios_rest import FORTIOS_REST_RESOURCES, from_fortios_rest
from nettwin.collect.rest_evidence import management_endpoint
from nettwin.collect.rest_transport import (
    JSON_MEDIA,
    MAX_RESPONSE_BYTES,
    YANG_JSON_MEDIA,
    RestTransport,
)
from nettwin.collect.transport import ReadResult, ReadStatus


class RestProfile(StrEnum):
    FORTIOS_MONITOR = "fortios_monitor"
    IOSXE_RESTCONF = "iosxe_restconf"


@dataclass(frozen=True)
class RestCollectionTarget:
    """Caller-supplied identity and profile, without authentication material."""

    profile: RestProfile
    device_id: str
    scope_id: str
    expected_serial: str
    host: str
    port: int = 443
    expected_vdom: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.profile, RestProfile):
            raise ValueError("explicit supported REST profile required")
        for value in (self.device_id, self.scope_id, self.expected_serial):
            if not isinstance(value, str) or not value.strip() or value != value.strip():
                raise ValueError("canonical device ID, scope ID and serial required")
        endpoint = management_endpoint(self.host, self.port)
        object.__setattr__(self, "host", endpoint[0])
        if self.profile == RestProfile.FORTIOS_MONITOR:
            value = self.expected_vdom
            if not isinstance(value, str) or not value.strip() or value != value.strip():
                raise ValueError("explicit expected FortiOS VDOM required")
        elif self.expected_vdom is not None:
            raise ValueError("VDOM does not apply to the IOS XE profile")

    @property
    def endpoint(self) -> tuple[str, int]:
        return self.host, self.port

    @property
    def resources(self) -> Mapping[str, str]:
        if self.profile == RestProfile.FORTIOS_MONITOR:
            return FORTIOS_REST_RESOURCES
        return CISCO_RESTCONF_RESOURCES

    @property
    def media_type(self) -> str:
        return JSON_MEDIA if self.profile == RestProfile.FORTIOS_MONITOR else YANG_JSON_MEDIA


def normalize_rest_capture(
    target: RestCollectionTarget, results: Mapping[str, ReadResult],
) -> EvidenceEnvelope:
    """Apply one explicitly selected adapter, including endpoint consistency."""
    if target.profile == RestProfile.FORTIOS_MONITOR:
        assert target.expected_vdom is not None  # guaranteed by target validation
        return from_fortios_rest(
            results, device_id=target.device_id, scope_id=target.scope_id,
            expected_serial=target.expected_serial, expected_vdom=target.expected_vdom,
            expected_host=target.host, expected_port=target.port,
        )
    return from_cisco_restconf(
        results, device_id=target.device_id, scope_id=target.scope_id,
        expected_serial=target.expected_serial, expected_host=target.host,
        expected_port=target.port,
    )


def collect_rest_evidence(
    target: RestCollectionTarget, transport: RestTransport,
) -> EvidenceEnvelope:
    """Collect at most three fixed resources from one authorized endpoint.

    Identity is read and normalized first. A failed identity, authentication
    or TLS failure, or exhausted evidence budget stops further acquisition.
    Other data-section failures remain explicit; they do not erase successful
    independent observations. This is not a transaction or an atomic snapshot.
    """
    if not transport.matches_profile(
        endpoint=target.endpoint, resources=target.resources, media_type=target.media_type,
    ):
        raise ValueError("REST transport configuration does not match collection target")

    results: dict[str, ReadResult] = {}
    used = 0
    for resource in target.resources:
        record = transport.read(resource)
        if isinstance(record.body, bytes):
            if len(record.body) > MAX_RESPONSE_BYTES - used:
                results[resource] = replace(record, status=ReadStatus.TOO_LARGE, body=None)
                break
            used += len(record.body)
        results[resource] = record
        if resource == "identity":
            partial = normalize_rest_capture(target, results)
            if partial.sections[target.resources["identity"]].status != EvidenceStatus.OBSERVED:
                return partial
        if record.status in {ReadStatus.AUTH_FAILED, ReadStatus.TLS_FAILED, ReadStatus.TOO_LARGE}:
            break
        if used == MAX_RESPONSE_BYTES:
            break
    return normalize_rest_capture(target, results)
