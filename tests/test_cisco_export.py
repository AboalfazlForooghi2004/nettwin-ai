"""Mock-only Cisco evidence export and CLI acceptance."""
from dataclasses import replace
from unittest.mock import Mock

import pytest

from nettwin.collect.cisco_export import (
    EXPORT_COMMANDS,
    CiscoExportError,
    collect_cisco_evidence,
    required_evidence_observed,
)
from nettwin.collect.cisco_ios import CommandResult, DeviceObservations
from nettwin.main import main


def observations():
    return DeviceObservations(
        host="192.0.2.1", device_id="r1", collected_at="", status="ok",
        commands=[CommandResult(command, "ok", "Cisco IOS Software" if index == 0 else "sample")
                  for index, command in enumerate(EXPORT_COMMANDS)],
    )


def collect(obs):
    factory = Mock()
    factory.return_value.collect.return_value = obs
    result = collect_cisco_evidence(
        host="192.0.2.1", port=22, username="lab", password="unit-test-secret",
        device_id="r1", scope_id="lab", factory=factory,
    )
    factory.return_value.collect.assert_called_once_with(commands=EXPORT_COMMANDS)
    return result


def test_cisco_export_explicit_scope():
    result = collect(observations())
    assert result.device_id == "r1"
    assert result.scope_id == "lab"
    assert required_evidence_observed(result)


@pytest.mark.parametrize("problem", ["identity", "hostname", "secret"])
def test_cisco_export_rejects_untrusted_output(problem):
    obs = observations()
    if problem == "identity":
        obs.commands[0] = replace(obs.commands[0], output="Unknown device")
    elif problem == "hostname":
        obs.device_id = "other"
    else:
        obs.commands[1] = replace(obs.commands[1], output="unit-test-secret")
    with pytest.raises(CiscoExportError) as error:
        collect(obs)
    assert "unit-test-secret" not in str(error.value)


def test_partial_evidence_is_not_complete():
    obs = observations()
    obs.commands[2] = replace(obs.commands[2], status="timeout")
    assert not required_evidence_observed(collect(obs))


def test_cisco_cli_private_export(tmp_path, monkeypatch, capsys):
    envelope = collect(observations())
    collector = Mock(return_value=envelope)
    monkeypatch.setattr("nettwin.collect.cisco_export.collect_cisco_evidence", collector)
    output = tmp_path / "cisco.json"
    args = ["collect-cisco", "--authorized-lab", "--host", "192.0.2.1",
            "--device-id", "r1", "--scope-id", "lab", "-o", str(output)]
    assert main(args) == 0
    assert output.stat().st_mode & 0o777 == 0o600
    before = output.read_bytes()
    assert main(args) == 1
    assert output.read_bytes() == before
    assert collector.call_count == 1
    capsys.readouterr()
