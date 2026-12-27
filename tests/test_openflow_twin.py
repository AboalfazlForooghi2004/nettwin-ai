from datetime import UTC, datetime, timedelta

import pytest

from nettwin.collect.digital_twin import (
    Freshness,
    ScopedOpenFlowSwitch,
    SectionFreshness,
    build_twin,
)
from nettwin.collect.openflow_inventory import parse_flow_inventory


def test_openflow_scope_and_freshness():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    switch = ScopedOpenFlowSwitch(
        device_id="host", switch_scope_id="switch",
        inventory=parse_flow_inventory("OFPST_FLOW reply (OF1.3):"),
        freshness=SectionFreshness(section="openflow", status=Freshness.FRESH, observed_at=now),
    )
    result = build_twin([], evaluated_at=now + timedelta(minutes=1),
                        max_age=timedelta(seconds=30), openflow_switches=[switch])
    assert result.openflow_switches[0].freshness.status == Freshness.STALE
    assert not result.ovs_databases
    with pytest.raises(ValueError, match="duplicate"):
        build_twin([], evaluated_at=now, max_age=timedelta(seconds=30),
                   openflow_switches=[switch, switch])
