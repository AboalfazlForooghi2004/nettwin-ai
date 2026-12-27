"""Unified HTTPS engine tests: all device responses are synthetic."""
import json
import ssl
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

import test_cisco_restconf as cisco
import test_fortios_rest as fortios
from nettwin.collect.evidence import EvidenceStatus
from nettwin.collect.normalized_facts import normalize_facts
from nettwin.collect.rest_collection import (
    RestCollectionTarget,
    RestProfile,
    collect_rest_evidence,
    normalize_rest_capture,
)
from nettwin.collect.rest_transport import RestTransport
from nettwin.collect.transport import ReadStatus


def target(profile=RestProfile.FORTIOS_MONITOR, **overrides):
    is_forti = profile == RestProfile.FORTIOS_MONITOR
    options = {
        "profile": profile, "device_id": "fixture", "scope_id": "lab",
        "expected_serial": fortios.SERIAL if is_forti else cisco.SERIAL,
        "host": "192.0.2.10", "expected_vdom": "root" if is_forti else None,
    }
    options.update(overrides)
    return RestCollectionTarget(**options)


def transport(spec, **overrides):
    options = {
        "host": spec.host, "port": spec.port, "allowed_cidrs": ("192.0.2.0/24",),
        "resources": spec.resources, "accept_media_type": spec.media_type,
    }
    options.update(overrides)
    return RestTransport(**options)


def response(data, media, status=200):
    reply = Mock()
    reply.status = status
    reply.getheader.side_effect = lambda name, default=None: (
        media if name == "Content-Type" else default
    )
    reply.read.return_value = json.dumps(data).encode()
    return reply


def observed(envelope, spec, key):
    return envelope.sections[spec.resources[key]].status


def fixture(spec, resource):
    return (
        fortios.payload(resource) if spec.profile == RestProfile.FORTIOS_MONITOR
        else cisco.fixture(resource)
    )


class TestRestCollection(unittest.TestCase):
    def test_both_profiles_use_fixed_identity_first_sequence(self):
        for profile in RestProfile:
            with self.subTest(profile=profile):
                spec = target(profile)
                with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
                    conn = factory.return_value
                    conn.getresponse.side_effect = [
                        response(fixture(spec, key), spec.media_type) for key in spec.resources
                    ]
                    result = collect_rest_evidence(spec, transport(spec))
                    assert [call.args for call in conn.request.call_args_list] == [
                        ("GET", path) for path in spec.resources.values()
                    ]
                    assert all(call.args == spec.endpoint for call in factory.call_args_list)
                assert result.scope_id == "lab"
                assert result.device_id == "fixture"
                assert all(observed(result, spec, key) == EvidenceStatus.OBSERVED for key in spec.resources)
                assert normalize_facts(result).interfaces
                assert normalize_facts(result).routes

    def test_wrong_serial_stops_before_inventory_for_both_profiles(self):
        for profile in RestProfile:
            spec = target(profile, expected_serial="WRONG-SERIAL")
            with self.subTest(profile=profile), patch(
                "nettwin.collect.rest_transport.http.client.HTTPSConnection",
            ) as factory:
                conn = factory.return_value
                conn.getresponse.return_value = response(fixture(spec, "identity"), spec.media_type)
                result = collect_rest_evidence(spec, transport(spec))
                assert conn.request.call_count == 1
                assert observed(result, spec, "identity") == EvidenceStatus.UNKNOWN
                assert observed(result, spec, "interfaces") == EvidenceStatus.MISSING
                assert observed(result, spec, "routes") == EvidenceStatus.MISSING
                assert not normalize_facts(result).interfaces

    def test_authentication_failure_stops_sequence(self):
        spec = target()
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            conn = factory.return_value
            conn.getresponse.side_effect = [
                response(fixture(spec, "identity"), spec.media_type),
                response({}, spec.media_type, status=403),
            ]
            result = collect_rest_evidence(spec, transport(spec))
            assert conn.request.call_count == 2
        assert observed(result, spec, "identity") == EvidenceStatus.OBSERVED
        assert observed(result, spec, "interfaces") == EvidenceStatus.FAILED
        assert observed(result, spec, "routes") == EvidenceStatus.MISSING

    def test_http_failure_preserves_independent_observed_routes(self):
        spec = target()
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            conn = factory.return_value
            conn.getresponse.side_effect = [
                response(fixture(spec, "identity"), spec.media_type),
                response({}, spec.media_type, status=500),
                response(fixture(spec, "routes"), spec.media_type),
            ]
            result = collect_rest_evidence(spec, transport(spec))
            assert conn.request.call_count == 3
        assert observed(result, spec, "interfaces") == EvidenceStatus.FAILED
        assert observed(result, spec, "routes") == EvidenceStatus.OBSERVED
        assert normalize_facts(result).routes

    def test_tls_failure_stops_sequence(self):
        spec = target()
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            conn = factory.return_value
            conn.request.side_effect = ssl.SSLError("fixture TLS failure")
            result = collect_rest_evidence(spec, transport(spec))
            assert conn.request.call_count == 1
        assert observed(result, spec, "identity") == EvidenceStatus.FAILED
        assert observed(result, spec, "interfaces") == EvidenceStatus.MISSING

    def test_profile_binding_rejected_before_connection(self):
        spec = target()
        for overrides in (
            {"host": "192.0.2.11"},
            {"port": 8443},
            {"resources": {**spec.resources, "extra": "/api/extra"}},
            {"resources": {**spec.resources, "identity": "/api/wrong"}},
        ):
            with self.subTest(overrides=overrides), patch(
                "nettwin.collect.rest_transport.http.client.HTTPSConnection",
            ) as factory:
                with self.assertRaises(ValueError):
                    collect_rest_evidence(spec, transport(spec, **overrides))
                factory.assert_not_called()
        # Same endpoint but the wrong profile and media type is also rejected.
        xe = target(RestProfile.IOSXE_RESTCONF)
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            with self.assertRaises(ValueError):
                collect_rest_evidence(xe, transport(spec))
            factory.assert_not_called()

    def test_target_requires_explicit_canonical_identity_and_profile(self):
        for options in (
            {"scope_id": " lab"}, {"device_id": ""}, {"expected_serial": " "},
            {"expected_vdom": None}, {"host": "example.test"}, {"host": "0.0.0.0"},
            {"port": True}, {"profile": "fortios_monitor"},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                target(**options)
        with self.assertRaises(ValueError):
            target(RestProfile.IOSXE_RESTCONF, expected_vdom="root")

    def test_offline_fortios_requires_same_endpoint_and_json_media(self):
        spec = target()
        batch = {key: fortios.record(key, endpoint=spec.endpoint) for key in spec.resources}
        assert observed(normalize_rest_capture(spec, batch), spec, "routes") == EvidenceStatus.OBSERVED
        for change in ({"endpoint": None}, {"endpoint": ("192.0.2.11", 443)}, {"media_type": "text/plain"}):
            with self.subTest(change=change):
                records = {**batch, "routes": replace(batch["routes"], **change)}
                result = normalize_rest_capture(spec, records)
                assert observed(result, spec, "routes") == EvidenceStatus.UNKNOWN
                assert not normalize_facts(result).routes

    def test_combined_budget_stops_and_drops_over_budget_body(self):
        spec = target()
        identity = response(fixture(spec, "identity"), spec.media_type)
        interfaces = response(fixture(spec, "interfaces"), spec.media_type)
        limit = len(identity.read.return_value) + len(interfaces.read.return_value) - 1
        with patch("nettwin.collect.rest_collection.MAX_RESPONSE_BYTES", limit), patch(
            "nettwin.collect.rest_transport.http.client.HTTPSConnection",
        ) as factory:
            conn = factory.return_value
            conn.getresponse.side_effect = [identity, interfaces]
            result = collect_rest_evidence(spec, transport(spec))
            assert conn.request.call_count == 2
        assert observed(result, spec, "identity") == EvidenceStatus.OBSERVED
        assert observed(result, spec, "interfaces") == EvidenceStatus.FAILED
        assert observed(result, spec, "routes") == EvidenceStatus.MISSING
        record = result.source_payload["rest_records"]["interfaces"]
        assert record["status"] == ReadStatus.TOO_LARGE
        assert record["response"] is None
