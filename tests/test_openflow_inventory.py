from nettwin.collect.openflow_inventory import parse_flow_inventory

HEADER = "OFPST_FLOW reply (OF1.3) (xid=0x2):\n"


def test_preserves_nested_actions_and_match():
    result = parse_flow_inventory(
        HEADER + " cookie=0x1, duration=2s, table=0, n_packets=2, n_bytes=80, "
        "priority=100,ip,in_port=1 actions=ct(table=2,zone=1),output:2\n"
    )
    assert result.complete
    flow = result.records[0]
    assert (flow.cookie, flow.table, flow.priority) == (1, 0, 100)
    assert flow.match == ("ip", "in_port=1")
    assert flow.actions == "ct(table=2,zone=1),output:2"


def test_partial_inventory_is_not_complete():
    result = parse_flow_inventory(
        HEADER + " cookie=0x1, table=0, priority=0 actions=drop\n"
        " cookie=0x2, table=255 actions=output:1\n"
    )
    assert not result.complete
    assert result.rejected_lines == (3,)
    assert len(result.records) == 1


def test_empty_and_default_priority():
    assert parse_flow_inventory(HEADER).complete
    assert not parse_flow_inventory("").complete
    result = parse_flow_inventory(HEADER + " cookie=0x0, table=1 actions=NORMAL")
    assert result.records[0].priority == 32768
