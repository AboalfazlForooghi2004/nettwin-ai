"""Mock-only validation of the direct collector; no sockets opened."""
from unittest.mock import Mock, patch

import pytest

from nettwin.collect.evidence import EvidenceStatus
from nettwin.collect.fortios_direct import (
    FortiosCollectionError,
    collect_fortios_direct,
    connect_direct,
)
from nettwin.collect.vendor import FORTIGATE_COMMANDS

IDENTITY = "Version: FortiGate-100F v7.4.4,build2662\n"


def collect(client, executor):
    return collect_fortios_direct(
        host="192.0.2.1", username="lab", password="unit-test-password",
        device_id="fw1", scope_id="root",
        connect_factory=lambda *_: client, executor=executor,
    )


def test_direct_fixed_commands_and_timestamp():
    client = Mock()
    executor = Mock(side_effect=[IDENTITY, "interface output", "route output", ""])
    evidence = collect(client, executor)
    assert [call.args[1] for call in executor.call_args_list] == list(FORTIGATE_COMMANDS)
    assert evidence.sections["get system status"].status == EvidenceStatus.OBSERVED
    assert evidence.sections["get system status"].observed_at.utcoffset() is not None
    assert evidence.sections["get system lldp neighbors"].status == EvidenceStatus.UNKNOWN
    client.close.assert_called_once()


@pytest.mark.parametrize("output", ["Serial-Number: unknown", "Cisco IOS Software", ""])
def test_identity_failure_stops_before_other_commands(output):
    client = Mock()
    executor = Mock(return_value=output)
    with pytest.raises(FortiosCollectionError, match="identity"):
        collect(client, executor)
    assert executor.call_count == 1
    client.close.assert_called_once()


def test_timeout_stops_without_partial_output_or_retry():
    client = Mock()
    executor = Mock(side_effect=[IDENTITY, TimeoutError("unit-test-password")])
    evidence = collect(client, executor)
    assert evidence.sections["get system interface"].status == EvidenceStatus.FAILED
    assert evidence.sections["get router info routing-table all"].status == EvidenceStatus.MISSING
    assert "unit-test-password" not in evidence.model_dump_json()
    assert executor.call_count == 2
    client.close.assert_called_once()


def test_strict_host_key_policy():
    paramiko = pytest.importorskip("paramiko")
    with patch("paramiko.SSHClient") as factory:
        client = factory.return_value
        connect_direct("192.0.2.1", "lab", "unit-test-password", 22, 5)
    client.load_system_host_keys.assert_called_once()
    assert isinstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.RejectPolicy)
    assert client.connect.call_args.kwargs["allow_agent"] is False
    assert client.connect.call_args.kwargs["look_for_keys"] is False


def test_host_key_failure_is_sanitized_and_closed():
    pytest.importorskip("paramiko")
    with patch("paramiko.SSHClient") as factory:
        client = factory.return_value
        client.connect.side_effect = RuntimeError("unit-test-password")
        with pytest.raises(FortiosCollectionError) as exc:
            connect_direct("192.0.2.1", "lab", "unit-test-password", 22, 5)
    assert "unit-test-password" not in str(exc.value)
    client.close.assert_called_once()
