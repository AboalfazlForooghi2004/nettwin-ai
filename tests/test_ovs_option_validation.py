import pytest

from nettwin.ovs_snapshot import _valid_option


@pytest.mark.parametrize(("kind", "key", "value"), [
    ("geneve", "password", "secret"),
    ("vxlan", "remote_ip", "not-an-ip"),
    ("vxlan", "key", "16777216"),
    ("geneve", "dst_port", "0"),
    ("patch", "peer", " "),
    ("system", "peer", "patch-a"),
])
def test_reject_unsafe_or_invalid_options(kind, key, value):
    assert not _valid_option(kind, key, value)


def test_allow_explicit_tunnel_options():
    assert _valid_option("geneve", "remote_ip", "flow")
    assert _valid_option("vxlan", "remote_ip", "192.0.2.1")
    assert _valid_option("vxlan", "key", "42")
    assert _valid_option("patch", "peer", "patch-a")
