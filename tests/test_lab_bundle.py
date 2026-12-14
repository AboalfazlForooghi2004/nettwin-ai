"""Public offline CLI contract and packaged entry point behavior."""
import json
from pathlib import Path

import pytest

from nettwin.collect.lab_bundle import load_bundle
from nettwin.main import main

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "multivendor-lab.json"


def test_candidate_diagnose_cli(capsys):
    assert main(["candidate-diagnose", str(EXAMPLE)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["path"]["status"] == "candidate_loop"
    assert report["findings"][0]["code"] == "CANDIDATE_ROUTING_LOOP"


def test_candidate_what_if_cli_does_not_change_input(capsys):
    original = EXAMPLE.read_bytes()
    assert main(["candidate-what-if", str(EXAMPLE)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["before"]["path"]["status"] == "candidate_loop"
    assert report["hypothetical_after"]["path"]["status"] == "no_observed_route"
    assert report["status_changed"]
    assert EXAMPLE.read_bytes() == original


def test_invalid_bundle_error_does_not_print_input(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text('{"private": "synthetic-secret-marker"}')
    assert main(["candidate-diagnose", str(path)]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert "synthetic-secret-marker" not in captured.err


def test_what_if_requires_explicit_removal(tmp_path, capsys):
    payload = json.loads(EXAMPLE.read_text())
    del payload["removal"]
    path = tmp_path / "no-change.json"
    path.write_text(json.dumps(payload))
    assert main(["candidate-what-if", str(path)]) == 1
    assert "Invalid" in capsys.readouterr().err


def test_bundle_file_limit(tmp_path, monkeypatch):
    path = tmp_path / "large.json"
    path.write_bytes(b"0123456789")
    monkeypatch.setattr("nettwin.collect.lab_bundle.MAX_BUNDLE_BYTES", 5)
    with pytest.raises(ValueError, match="size limit"):
        load_bundle(path)


def test_bundle_rejects_naive_time(tmp_path):
    payload = json.loads(EXAMPLE.read_text())
    payload["evaluated_at"] = "2026-01-01T00:00:00"
    path = tmp_path / "naive.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError):
        load_bundle(path)


def test_link_outage_cli(capsys):
    path = EXAMPLE.with_name("multivendor-link-outage.json")
    original = path.read_bytes()
    assert main(["candidate-what-if", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["before"]["path"]["status"] == "candidate_loop"
    assert report["hypothetical_after"]["path"]["status"] == "hypothetical_link_unavailable"
    assert path.read_bytes() == original


def test_what_if_rejects_multiple_changes(tmp_path, capsys):
    payload = json.loads(EXAMPLE.read_text())
    outage = json.loads(EXAMPLE.with_name("multivendor-link-outage.json").read_text())
    payload["link_failure"] = outage["link_failure"]
    path = tmp_path / "multiple.json"
    path.write_text(json.dumps(payload))
    assert main(["candidate-what-if", str(path)]) == 1
    assert "Invalid" in capsys.readouterr().err


def test_next_hop_cli(capsys):
    path = EXAMPLE.with_name("multivendor-next-hop.json")
    assert main(["candidate-what-if", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["before"]["path"]["status"] == "candidate_loop"
    assert report["hypothetical_after"]["path"]["status"] == "insufficient_evidence"



def test_bundle_build_replays_existing_synthetic_evidence(tmp_path, capsys):
    payload = json.loads(EXAMPLE.read_text())
    evidence_paths = []
    for index, record in enumerate(payload.pop("envelopes")):
        path = tmp_path / f"evidence-{index}.json"
        path.write_text(json.dumps(record))
        evidence_paths.append(str(path))
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(payload))
    output = tmp_path / "bundle.json"
    args = ["bundle-build", str(manifest), *evidence_paths, "-o", str(output)]
    assert main(args) == 0
    capsys.readouterr()
    assert output.stat().st_mode & 0o777 == 0o600
    original = output.read_bytes()
    assert main(args) == 1
    assert output.read_bytes() == original
    capsys.readouterr()
    assert main(["candidate-diagnose", str(output)]) == 0
    assert json.loads(capsys.readouterr().out)["path"]["status"] == "candidate_loop"


def test_bundle_build_rejects_duplicate_scope(tmp_path, capsys):
    payload = json.loads(EXAMPLE.read_text())
    record = payload.pop("envelopes")[0]
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps(record))
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(payload))
    output = tmp_path / "bundle.json"
    assert main(["bundle-build", str(manifest), str(evidence), str(evidence), "-o", str(output)]) == 1
    assert not output.exists()
    assert "failed" in capsys.readouterr().err


def test_bundle_build_rejects_embedded_evidence(tmp_path, capsys):
    output = tmp_path / "bundle.json"
    assert main(["bundle-build", str(EXAMPLE), str(EXAMPLE), "-o", str(output)]) == 1
    assert not output.exists()
    assert "failed" in capsys.readouterr().err


def test_linux_import_preserves_snapshot_and_scope(tmp_path, capsys):
    source = tmp_path / "linux.json"
    snapshot = {"schema_version": 1, "sections": {"links": {"status": "ok", "data": []}}}
    source.write_text(json.dumps(snapshot))
    output = tmp_path / "evidence.json"
    assert main(["evidence-linux", str(source), "--device-id", "linux",
                 "--scope-id", "ns-blue", "-o", str(output)]) == 0
    report = json.loads(output.read_text())
    assert report["source_payload"] == snapshot
    assert report["scope_id"] == "ns-blue"
    assert report["sections"]["links"]["status"] == "observed"
    assert output.stat().st_mode & 0o777 == 0o600
    assert source.read_text() == json.dumps(snapshot)
    capsys.readouterr()
