from __future__ import annotations

import os
import sys

from conftest import fixture, verify, write_lines

NIL = "00000000-0000-0000-0000-000000000000"
STAMP = "2026-12-20T09:00:00.000000Z"


def system_rows(vc, count=3, tag=None):
    tag = vc.SYSTEM_TAG if tag is None else tag
    prev = bytes(32)
    rows = []
    for i in range(1, count + 1):
        row = {
            "hash_version": 2,
            "tenant_id": NIL,
            "stream": "system",
            "sequence_num": i,
            "event_id": f"migrations-{i}",
            "ai_system_id": NIL,
            "kind": "operator.migrations_applied",
            "occurred_at": STAMP,
            "received_at": STAMP,
            "trace_id": None,
            "parent_event_id": None,
            "content_mode": "none",
            "payload": None,
            "payload_hash": None,
            "commitment_scheme": None,
            "source": None,
            "source_seq": None,
            "prev_hash": prev.hex(),
        }
        digest = vc.event_hash(row, None, prev, tag)
        row["event_hash"] = digest.hex()
        prev = digest
        rows.append(row)
    return rows


def system_export(rows, **trailer):
    body = {"tenant_id": NIL, "count": len(rows), "checkpoints": 0}
    body.update(trailer)
    return [*rows, {"trailer": body}]


def write_system(tmp_path, vc, rows=None, **trailer):
    rows = system_rows(vc) if rows is None else rows
    return write_lines(tmp_path / "system.jsonl", system_export(rows, **trailer))


def test_system_export_verifies_with_system(tmp_path, vc):
    path = write_system(tmp_path, vc)
    result = verify(path, "--system")
    assert result.returncode == 0, result.stdout
    assert f"OK: 3 events, tenant {NIL}" in result.stdout


def test_system_flag_and_tenant_do_not_combine(tmp_path, vc):
    path = write_system(tmp_path, vc)
    assert verify(path, "--system", "--tenant", NIL).returncode == 1
    assert verify(path, "--system", "--tenant", "0193e5a0-0000-7000-8000-000000000001").returncode == 1
    assert verify(path, "--tenant", NIL).returncode == 1


def test_system_export_fails_without_system_flag(tmp_path, vc):
    path = write_system(tmp_path, vc)
    result = verify(path)
    assert result.returncode == 1
    assert "reserved for the system chain" in result.stdout


def test_tenant_export_fails_with_system_flag(vc):
    result = verify(fixture("export.jsonl"), "--system")
    assert result.returncode == 1


def test_system_tag_is_required(tmp_path, vc):
    path = write_system(tmp_path, vc, rows=system_rows(vc, tag=vc.TAG))
    assert verify(path, "--system").returncode == 1
    tenant_tagged = verify(path)
    assert tenant_tagged.returncode == 1


def test_system_row_rules(tmp_path, vc):
    good = system_rows(vc)

    def fails(rows, needle):
        path = write_system(tmp_path, vc, rows=rows)
        result = verify(path, "--system")
        assert result.returncode == 1, result.stdout
        assert needle in result.stdout, result.stdout

    bad = [dict(row) for row in good]
    bad[0]["tenant_id"] = "0193e5a0-0000-7000-8000-000000000001"
    fails(bad, "tenant_id must be the nil UUID")

    bad = [dict(row) for row in good]
    bad[0]["ai_system_id"] = "0193e5a0-0000-7000-8000-000000000001"
    fails(bad, "ai_system_id must be the nil UUID")

    bad = [dict(row) for row in good]
    bad[0]["stream"] = "main"
    fails(bad, "stream must be system")

    bad = [dict(row) for row in good]
    bad[0]["source"] = "abcdefghijklmnopqrstuvwxyz"
    bad[0]["source_seq"] = 1
    fails(bad, "has no source or source_seq")

    v1 = [dict(row) for row in good]
    for row in v1:
        row["hash_version"] = 1
        row.pop("source")
        row.pop("source_seq")
    fails(v1, "hash_version 2")

    redacted = [
        {"sequence_num": 1, "prev_hash": "0" * 64, "event_hash": "0" * 64, "redacted": True},
        good[1],
    ]
    rows = system_export(redacted)
    path = write_lines(tmp_path / "redacted.jsonl", rows)
    result = verify(path, "--system")
    assert result.returncode == 1
    assert "redacted lines in a system chain export" in result.stdout or "does not link" in result.stdout


def test_system_trailer_tenant_is_nil(tmp_path, vc):
    path = write_system(tmp_path, vc, tenant_id="0193e5a0-0000-7000-8000-000000000001")
    result = verify(path, "--system")
    assert result.returncode == 1
    assert "trailer tenant" in result.stdout


def test_system_export_json_and_head(tmp_path, vc):
    rows = system_rows(vc)
    path = write_system(tmp_path, vc, rows=rows)
    good = verify(path, "--system", "--head", rows[-1]["event_hash"], "--json")
    assert good.returncode == 0
    assert '"verdict": "ok"' in good.stdout
    assert verify(path, "--system", "--head", "0" * 64).returncode == 1


def empty_export(tenant=NIL, **trailer):
    body = {"tenant_id": tenant, "count": 0, "checkpoints": 0}
    body.update(trailer)
    return [{"trailer": body}]


def test_reserved_nil_tenant_rejected_in_tenant_mode(tmp_path):
    path = write_lines(tmp_path / "empty-system.jsonl", empty_export())
    assert verify(path).returncode == 1
    assert verify(path, "--tenant", NIL).returncode == 1
    assert verify(path, "--system").returncode == 0
    other = write_lines(tmp_path / "empty-tenant.jsonl", empty_export("0193e5a0-0000-7000-8000-000000000001"))
    assert verify(other).returncode == 0
    assert verify(other, "--tenant", "0193e5a0-0000-7000-8000-000000000001").returncode == 0
    assert verify(other, "--system").returncode == 1


def test_redacted_only_http_export_for_nil_tenant_rejected(tmp_path):
    http = {
        "tenant_id": NIL,
        "count": 1,
        "from_seq": 1,
        "to_seq": 1,
        "anchor": None,
        "redacted": 1,
    }
    rows = [
        {"sequence_num": 1, "prev_hash": "0" * 64, "event_hash": "0" * 64, "redacted": True},
        {"trailer": http},
    ]
    path = write_lines(tmp_path / "redacted-nil.jsonl", rows)
    assert verify(path).returncode == 1
    assert verify(path, "--tenant", NIL).returncode == 1
    assert verify(path, "--allow-redacted", "1").returncode == 1
    assert verify(path, "--system").returncode == 1
    assert verify(path, "--system", "--allow-redacted", "1").returncode == 1


def test_evidence_pack_system_flag(tmp_path, monkeypatch):
    import importlib.util

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("evidence_pack", os.path.join(root, "evidence_pack.py"))
    ep = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ep)
    calls = []

    def fake_run(args):
        calls.append(args)
        return {"verdict": "ok", "checks": [], "chain": {"status": "ok", "tenant_id": NIL, "head": "0" * 64}}

    monkeypatch.setattr(ep, "run_verifier", fake_run)
    system = write_system(tmp_path, _vc())
    out = tmp_path / "pack"
    monkeypatch.setattr(sys, "argv", ["evidence_pack.py", "build", "--export", system, "--out", str(out), "--system"])
    assert ep.main() == 0
    assert "--system" in calls[-1] and "--tenant" not in calls[-1]
    monkeypatch.setattr(sys, "argv", [
        "evidence_pack.py", "check", str(out),
        "--pubkey", fixture("test-keys.json"), "--tsa-ca", fixture("test-tsa-ca.pem"), "--system",
    ])
    assert ep.main() == 0
    assert "--system" in calls[-1] and "--tenant" not in calls[-1]
    monkeypatch.setattr(sys, "argv", [
        "evidence_pack.py", "build", "--export", system, "--out", str(tmp_path / "pack2"),
        "--system", "--tenant", NIL,
    ])
    try:
        ep.main()
        raise AssertionError("--system with --tenant was accepted")
    except SystemExit as err:
        assert err.code == 1


def _vc():
    import conftest
    spec = __import__("importlib.util").util.spec_from_file_location("verify_chain", conftest.VERIFIER)
    module = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
