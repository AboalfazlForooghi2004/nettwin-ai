"""RESTCONF-specific transport boundaries, without external network access."""
import base64
import unittest
from unittest.mock import Mock, patch

from nettwin.collect.cisco_restconf import CISCO_RESTCONF_RESOURCES
from nettwin.collect.rest_transport import YANG_JSON_MEDIA, RestTransport
from nettwin.collect.transport import ReadStatus


def reader(**overrides):
    options = {
        "host": "192.0.2.1",
        "allowed_cidrs": ("192.0.2.0/24",),
        "resources": {"identity": "/api/v1/status"},
        "bearer_token": "fixture-token",
        "max_response_bytes": 64,
    }
    options.update(overrides)
    return RestTransport(**options)


def response(*, headers):
    value = Mock()
    value.status = 200
    value.getheader.side_effect = lambda name, default=None: headers.get(name, default)
    value.read.return_value = b'{"version":"example"}'
    return value


def restconf(**overrides):
    options = {
        "bearer_token": None, "basic_auth": ("fixture-user", "fixture-password"),
        "resources": CISCO_RESTCONF_RESOURCES, "accept_media_type": YANG_JSON_MEDIA,
    }
    options.update(overrides)
    return reader(**options)


class TestRestconfTransport(unittest.TestCase):
    def test_namespace_qualified_get_and_basic_auth(self):
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            connection = factory.return_value
            connection.getresponse.return_value = response(headers={"Content-Type": YANG_JSON_MEDIA})
            client: RestTransport = restconf()
            result = client.read("identity")
            connection.request.assert_called_once_with(
                "GET", CISCO_RESTCONF_RESOURCES["identity"],
                headers={
                    "Accept": YANG_JSON_MEDIA, "Accept-Encoding": "identity",
                    "Authorization": "Basic " + base64.b64encode(b"fixture-user:fixture-password").decode("ascii"),
                },
            )
            assert result.status == ReadStatus.OK
            assert result.endpoint == ("192.0.2.1", 443)
            assert result.media_type == YANG_JSON_MEDIA
            assert "fixture-password" not in repr(result)
            assert "fixture-user" not in repr(result)

    def test_reject_operations_and_unapproved_path_syntax(self):
        for path in (
            "/restconf/operations/cisco-ia:save-config",
            "/restconf/data/ietf-routing:routing-state?depth=1",
            "/restconf/data/ietf-routing:routing-state/../other",
            "/restconf/data/ietf-routing:routing-state/interface=Gi0%2F1",
            "/restconf/data/unqualified",
            "/restconf/data/a:b:c",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                restconf(resources={"identity": path})
        with self.assertRaises(ValueError):
            reader(resources=CISCO_RESTCONF_RESOURCES)

    def test_conflicting_or_unsafe_auth_rejected(self):
        for config in (
            {"bearer_token": "fixture-token"},
            {"basic_auth": ("invalid:user", "fixture")},
            {"basic_auth": ("user", "fixture\r\n")},
            {"basic_auth": ("user", "")},
            {"accept_media_type": "application/xml"},
        ):
            with self.subTest(config=config), self.assertRaises(ValueError):
                restconf(**config)

    def test_wrong_yang_media_does_not_return_body(self):
        reply = response(headers={"Content-Type": "application/json"})
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            factory.return_value.getresponse.return_value = reply
            result = restconf().read("interfaces")
            reply.read.assert_not_called()
        assert result.status == ReadStatus.INVALID_RESPONSE
        assert result.body is None
