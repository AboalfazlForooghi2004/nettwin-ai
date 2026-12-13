"""Offline tests for Linux snapshot collection and the CLI."""
from __future__ import annotations

import json
import stat
import subprocess

from nettwin import linux_snapshot
from nettwin.main import main


def successful(command, **kwargs):
    payload = {"nftables": []} if command[0] == "nft" else []
    return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")


def test_complete_snapshot(monkeypatch):
    monkeypatch.setattr(subprocess, "run", successful)
    result = linux_snapshot.collect_snapshot()
    assert result["complete"] is True
    assert result["schema_version"] == 1
    assert result["atomic"] is False
    assert set(result["sections"]) == set(linux_snapshot.COMMANDS)
    assert all(s["status"] == "ok" for s in result["sections"].values())


def test_permission_failure_not_empty_ruleset(monkeypatch):
    def runner(command, **kwargs):
        if command[0] == "nft":
            return subprocess.CompletedProcess(command, 1, "", "Operation not permitted")
        return successful(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", runner)
    result = linux_snapshot.collect_snapshot()
    assert result["complete"] is False
    assert result["sections"]["nftables"]["status"] == "error"
    assert "data" not in result["sections"]["nftables"]


def test_unavailable_timeout_and_invalid_json(monkeypatch):
    def runner(command, **kwargs):
        if command == linux_snapshot.COMMANDS["links"]:
            raise FileNotFoundError()
        if command == linux_snapshot.COMMANDS["addresses"]:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        if command == linux_snapshot.COMMANDS["routes_v4"]:
            return subprocess.CompletedProcess(command, 0, "{invalid", "")
        if command == linux_snapshot.COMMANDS["rules_v4"]:
            return subprocess.CompletedProcess(command, 0, "{}", "")
        return successful(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", runner)
    sections = linux_snapshot.collect_snapshot()["sections"]
    assert sections["links"]["status"] == "unavailable"
    assert sections["addresses"]["status"] == "timeout"
    assert sections["routes_v4"]["status"] == "error"
    assert sections["rules_v4"]["status"] == "error"
    assert sections["routes_v6"]["status"] == "ok"


def test_cli_saves_private_file_and_refuses_overwrite(monkeypatch, tmp_path):
    monkeypatch.setattr("nettwin.main.platform.system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "run", successful)
    path = tmp_path / "snapshot.json"
    assert main(["snapshot", "-o", str(path)]) == 0
    original = path.read_bytes()
    assert json.loads(original)["complete"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert main(["snapshot", "-o", str(path)]) == 1
    assert path.read_bytes() == original


def test_cli_partial_snapshot_exit_status(monkeypatch, tmp_path):
    monkeypatch.setattr("nettwin.main.platform.system", lambda: "Linux")
    monkeypatch.setattr(
        subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 1, "", "denied"),
    )
    path = tmp_path / "partial.json"
    assert main(["snapshot", "-o", str(path)]) == 2
    assert not json.loads(path.read_text())["complete"]


def test_cli_rejects_non_linux(monkeypatch, tmp_path):
    monkeypatch.setattr("nettwin.main.platform.system", lambda: "Darwin")
    path = tmp_path / "snapshot.json"
    assert main(["snapshot", "-o", str(path)]) == 1
    assert not path.exists()
