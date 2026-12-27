"""Contract and mock HTTPS tests: no external network requests."""
import ssl
import unittest
from unittest.mock import Mock, patch

from nettwin.collect.rest_transport import RestTransport
from nettwin.collect.transport import ReadOnlyTransport, ReadStatus, TransportKind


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


def response(body=b'{"version":"example"}', *, status=200, headers=None):
    value = Mock()
    value.status = status
    fields = {"Content-Type": "application/json"} if headers is None else headers
    value.getheader.side_effect = lambda name, default=None: fields.get(name, default)
    value.read.return_value = body
    return value


class TestRestTransport(unittest.TestCase):
    def test_explicit_get_and_result_contract(self):
        client: ReadOnlyTransport = reader()
        reply = response(headers={"Content-Type": "application/json; charset=utf-8"})
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            connection = factory.return_value
            connection.getresponse.return_value = reply
            result = client.read("identity")
            factory.assert_called_once()
            assert factory.call_args.args == ("192.0.2.1", 443)
            tls = factory.call_args.kwargs["context"]
            assert tls.verify_mode == ssl.CERT_REQUIRED
            assert tls.check_hostname
            assert tls.minimum_version >= ssl.TLSVersion.TLSv1_2
            connection.request.assert_called_once_with(
                "GET", "/api/v1/status",
                headers={
                    "Accept": "application/json", "Accept-Encoding": "identity",
                    "Authorization": "Bearer fixture-token",
                },
            )
            reply.read.assert_called_once_with(65)
            reply.close.assert_called_once()
            connection.close.assert_called_once()
        assert result.status == ReadStatus.OK
        assert result.transport == TransportKind.REST_HTTPS
        assert result.resource_id == "identity"
        assert result.body == b'{"version":"example"}'
        assert result.media_type == "application/json"
        assert result.started_at <= result.finished_at
        assert result.started_at.utcoffset() is not None
        assert "fixture-token" not in repr(result)
        assert "example" not in repr(result)

    def test_unknown_resource_never_connects(self):
        client = reader()
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            result = client.read("/arbitrary")
            factory.assert_not_called()
        assert result.status == ReadStatus.UNSUPPORTED
        assert result.resource_id is None
        assert result.body is None

    def test_resource_map_is_copied(self):
        resources = {"identity": "/api/v1/status"}
        client = reader(resources=resources)
        resources["new"] = "/api/v1/new"
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            assert client.read("new").status == ReadStatus.UNSUPPORTED
            factory.assert_not_called()

    def test_destination_must_be_literal_in_scope(self):
        for config in (
            {"host": "example.test"},
            {"host": "192.0.3.1"},
            {"host": "https://192.0.2.1"},
            {"host": "224.0.0.1", "allowed_cidrs": ("224.0.0.0/4",)},
            {"allowed_cidrs": ()},
            {"allowed_cidrs": ("192.0.2.1/24",)},
        ):
            with self.subTest(config=config), self.assertRaises(ValueError):
                reader(**config)

    def test_rejected_resource_paths(self):
        for path in (
            "https://example.test/api", "//example.test/api", "/api/../status",
            "/api/status?foo=x", "/api/%2e%2e/status", "/api/status#fragment",
            "/api/a\\b", "/api/a\r\nheader: x", "/api//status",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                reader(resources={"identity": path})

    def test_invalid_limits_and_token_rejected(self):
        for config in (
            {"port": 0}, {"port": True}, {"timeout": 0},
            {"timeout": float("nan")}, {"timeout": float("inf")},
            {"timeout": 10**400}, {"max_response_bytes": 0},
            {"max_response_bytes": 9 * 1024 * 1024},
            {"bearer_token": "fixture\r\nInjected: x"},
        ):
            with self.subTest(config=config), self.assertRaises(ValueError):
                reader(**config)

    def test_http_failure_does_not_read_or_redirect(self):
        for status, expected in (
            (301, ReadStatus.HTTP_FAILED), (302, ReadStatus.HTTP_FAILED),
            (401, ReadStatus.AUTH_FAILED), (403, ReadStatus.AUTH_FAILED),
            (404, ReadStatus.HTTP_FAILED), (500, ReadStatus.HTTP_FAILED),
        ):
            with self.subTest(status=status):
                reply = response(b"private error", status=status)
                with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
                    connection = factory.return_value
                    connection.getresponse.return_value = reply
                    result = reader().read("identity")
                    factory.assert_called_once()
                    connection.request.assert_called_once()
                    reply.read.assert_not_called()
                    reply.close.assert_called_once()
                    connection.close.assert_called_once()
                assert result.status == expected
                assert result.http_status == status
                assert result.body is None

    def test_size_limits_before_and_after_read(self):
        for reply, read_called in (
            (response(headers={"Content-Type": "application/json", "Content-Length": "65"}), False),
            (response(b"x" * 65), True),
        ):
            with self.subTest(read_called=read_called):
                with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
                    factory.return_value.getresponse.return_value = reply
                    result = reader().read("identity")
                assert result.status == ReadStatus.TOO_LARGE
                assert result.body is None
                assert reply.read.called == read_called

    def test_invalid_json_and_media_never_return_body(self):
        replies = [
            response(b"bad json"),
            response(b'{"x":1,"x":2}'),
            response(b'{"x":NaN}'),
            response(b"\xff"),
            response(headers={"Content-Type": "text/html"}),
            response(headers={"Content-Type": "application/json", "Content-Encoding": "gzip"}),
            response(headers={"Content-Type": "application/json", "Content-Length": "1, 2"}),
            response(headers={"Content-Type": "application/json", "Content-Length": "64"}),
            response(headers={
                "Content-Type": "application/json", "Content-Length": "20",
                "Transfer-Encoding": "chunked",
            }),
        ]
        for reply in replies:
            with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
                factory.return_value.getresponse.return_value = reply
                result = reader().read("identity")
            assert result.status == ReadStatus.INVALID_RESPONSE
            assert result.body is None

    def test_valid_json_plus_media_and_declared_length(self):
        body = b'{"ok":true}'
        reply = response(body, headers={
            "Content-Type": "application/yang-data+json",
            "Content-Length": str(len(body)),
        })
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            factory.return_value.getresponse.return_value = reply
            result = reader(bearer_token=None).read("identity")
            assert "Authorization" not in factory.return_value.request.call_args.kwargs["headers"]
        assert result.status == ReadStatus.OK
        assert result.body == body

    def test_failures_are_classified_and_cleaned_up(self):
        for error, expected in (
            (ssl.SSLCertVerificationError("private marker"), ReadStatus.TLS_FAILED),
            (TimeoutError("private marker"), ReadStatus.TIMEOUT),
            (OSError("private marker"), ReadStatus.CONNECTION_FAILED),
        ):
            with self.subTest(expected=expected):
                with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
                    connection = factory.return_value
                    connection.request.side_effect = error
                    result = reader().read("identity")
                    connection.close.assert_called_once()
                    connection.getresponse.assert_not_called()
                assert result.status == expected
                assert result.body is None
                assert "private marker" not in repr(result)

    def test_failure_during_body_read_closes_response(self):
        reply = response()
        reply.read.side_effect = TimeoutError("private marker")
        with patch("nettwin.collect.rest_transport.http.client.HTTPSConnection") as factory:
            connection = factory.return_value
            connection.getresponse.return_value = reply
            result = reader().read("identity")
            reply.close.assert_called_once()
            connection.close.assert_called_once()
        assert result.status == ReadStatus.TIMEOUT
        assert result.body is None
