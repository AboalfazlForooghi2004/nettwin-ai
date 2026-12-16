from datetime import timedelta

from nettwin.collect.digital_twin import build_twin
from test_ovs_evidence import NOW, capture, evidence


def test_options_in_digital_twin():
    raw = capture()
    a, b, c = raw["tables"]["Interface"]
    a.update(type="patch", selected_options={"peer": "eth1"})
    b.update(type="patch", selected_options={"peer": "eth0"})
    c.update(type="geneve", selected_options={"remote_ip": "flow", "key": "42"})
    twin = build_twin([], evaluated_at=NOW, max_age=timedelta(hours=1),
                      ovs_evidence=[evidence(raw)])
    facts = twin.ovs_databases[0].facts
    assert len(facts.patch_connections) == 1
    assert facts.interfaces[2].tunnel.remote.mode == "flow"
    assert facts.interfaces[2].tunnel.ingress_key.value == 42
    assert facts.model_dump(mode="json")["patch_connections"]
