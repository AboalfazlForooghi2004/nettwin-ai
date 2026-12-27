"""Synthetic read-only OpenFlow collector regressions."""
import subprocess
from unittest.mock import patch

import pytest

from nettwin.openflow_snapshot import collect_openflow

SOCKET = "/run/openvswitch/br0.mgmt"


@patch("nettwin.openflow_snapshot.subprocess.run")
def test_fixed_local_query(run):
    native = b"OFPST_FLOW reply (OF1.3):\n cookie=0x0, table=0, priority=0 actions=drop\n"
    run.return_value = subprocess.CompletedProcess([], 0, stdout=native)
    result = collect_openflow(SOCKET, timeout=5)
    assert run.call_args.args[0] == (
        "ovs-ofctl", "-O", "OpenFlow13", "--timeout=5", "dump-flows", f"unix:{SOCKET}",
    )
    assert run.call_args.kwargs["timeout"] == 6
    assert result["native_text"] == native.decode()
    assert result["status"] == "ok"


@patch("nettwin.openflow_snapshot.subprocess.run")
def test_reject_remote_and_invalid_timeout(run):
    for path in ("tcp:host:6653", "br0", "/run/../db.sock", "/run/db.sock,tcp:host"):
        with pytest.raises(ValueError):
            collect_openflow(path)
    for timeout in (True, 0, 61):
        with pytest.raises(ValueError):
            collect_openflow(SOCKET, timeout=timeout)
    run.assert_not_called()


@patch("nettwin.openflow_snapshot.subprocess.run")
def test_failures_discard_native_text(run):
    for raw in (b"", b"\xff", b"\x00"):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=raw)
        result = collect_openflow(SOCKET)
        assert result["status"] == "invalid_response"
        assert "native_text" not in result
    run.return_value = subprocess.CompletedProcess([], 1, stdout=b"private")
    assert collect_openflow(SOCKET)["status"] == "error"
    run.side_effect = subprocess.TimeoutExpired("ovs-ofctl", 10)
    assert collect_openflow(SOCKET)["status"] == "timeout"
