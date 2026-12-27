from nettwin.collect.ovs_tunnels import interpret_options


def test_fixed_and_flow_options():
    result = interpret_options("geneve", {
        "remote_ip": "flow", "local_ip": "2001:0db8::1",
        "key": "100", "out_key": "flow", "dst_port": "6081",
    })
    assert result.remote.mode == "flow"
    assert result.local.value == "2001:db8::1"
    assert result.ingress_key.value == 100
    assert result.egress_key.mode == "flow"
    assert result.destination_port == 6081


def test_missing_and_invalid_options():
    result = interpret_options("vxlan", {
        "remote_ip": "hostname", "key": "16777216", "dst_port": "0",
    })
    assert result.remote.mode == "unknown"
    assert result.ingress_key.mode == "unknown"
    assert result.local.mode == "unknown"
    assert result.destination_port is None
