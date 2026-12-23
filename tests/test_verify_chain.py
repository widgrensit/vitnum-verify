from __future__ import annotations

import hashlib
import subprocess

import pytest
from conftest import fixture, read_lines, verify, verify_json, write_lines

TRUST = ("--pubkey", fixture("test-keys.json"), "--tsa-ca", fixture("test-tsa-ca.pem"))


def trailer(rows: list[dict]) -> dict:
    return rows[-1]["trailer"]


def anchor(seq: int) -> str:
    row = next(r for r in read_lines("export.jsonl") if r.get("sequence_num") == seq)
    return f"{seq}:{row['event_hash']}"


def statuses(result: dict, check: str) -> list[str]:
    return [c["status"] for c in result["checks"] if c["check"] == check]


def test_known_vectors(vc):
    """The envelope vectors vitnum's own Erlang tests pin, so this verifier hashes as the server does."""
    row = {
        "hash_version": 1,
        "tenant_id": "0193e5a0-0000-7000-8000-000000000001",
        "stream": "main",
        "sequence_num": 1,
        "event_id": "evt-Åsa-1",
        "ai_system_id": "0193e5a0-0000-7000-8000-000000000002",
        "kind": "tool.call",
        "occurred_at": "2026-12-19T00:01:02.123456Z",
        "received_at": "2026-12-19T00:01:03.000001Z",
        "trace_id": None,
        "parent_event_id": "",
        "content_mode": "full",
        "commitment_scheme": None,
    }
    payload = hashlib.sha256('{"name":"Åsa"}'.encode()).digest()
    assert vc.event_hash(row, payload, vc.GENESIS).hex() == (
        "34d97c5c284bde5a4ecef5980074cc4e4972cf8ad6d613ac87b0abd29cf05055"
    )
    hashed = {**row, "content_mode": "hashed", "commitment_scheme": "jcs-hmac-sha256-v1"}
    assert vc.event_hash(hashed, payload, vc.GENESIS).hex() == (
        "a3dadce5e967e1b985b2fd143d8a9e5b5d3da5b33885e3d10628c59b4e22c08b"
    )


def test_valid_chain_ok():
    result = verify(fixture("export.jsonl"))
    assert result.returncode == 0, result.stdout
    assert result.stdout.startswith("OK: 8 events")


def test_edited_event_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[3]["kind"] = "tool.call"
    result = verify(write_lines(tmp_path / "edited.jsonl", rows))
    assert result.returncode == 1
    assert "sequence 4: event hash does not match its fields" in result.stdout


def test_edited_payload_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[0]["payload"] = "eyJtb2RlbCI6Im90aGVyIn0="
    result = verify(write_lines(tmp_path / "edited.jsonl", rows))
    assert result.returncode == 1
    assert "payload does not match its hash" in result.stdout


def test_deleted_event_fails(tmp_path):
    rows = read_lines("export.jsonl")
    del rows[3]
    trailer(rows)["count"] -= 1
    result = verify(write_lines(tmp_path / "deleted.jsonl", rows))
    assert result.returncode == 1
    assert "sequence gap" in result.stdout


def test_truncated_without_trailer_fails(tmp_path):
    rows = read_lines("export.jsonl")[:-1]
    result = verify(write_lines(tmp_path / "cut.jsonl", rows))
    assert result.returncode == 1
    assert "no trailer line" in result.stdout


def test_truncation_fails_against_kept_checkpoints(tmp_path):
    rows = read_lines("export.jsonl")
    cut = rows[:5] + [rows[-1]]
    trailer(cut).update(count=5, to_seq=5)
    path = write_lines(tmp_path / "cut.jsonl", cut)
    assert verify(path).returncode == 0
    code, result = verify_json(path, "--checkpoints", fixture("checkpoints.json"), *TRUST)
    assert code == 1
    assert result["chain"]["status"] == "ok"
    match = {c["sequence_num"]: c for c in result["checks"] if c["check"] == "chain_match"}
    assert match[3]["status"] == "ok"
    assert match[6]["status"] == "fail"
    assert "events after it were removed" in match[6]["detail"]


def test_kept_checkpoint_missing_from_export_fails(tmp_path):
    rows = read_lines("chain.jsonl")
    del rows[1]
    trailer(rows)["checkpoints"] = 1
    code, result = verify_json(write_lines(tmp_path / "chain.jsonl", rows),
                               "--checkpoints", fixture("checkpoints.json"), *TRUST)
    assert code == 1
    kept = [c for c in result["checks"] if c["check"] == "kept"]
    assert [(c["sequence_num"], c["status"]) for c in kept] == [(6, "fail")]


def test_broken_http_export_does_not_report_kept_checkpoints_missing(tmp_path):
    """An HTTP export never lists checkpoints, also when its chain breaks before the trailer."""
    rows = read_lines("export.jsonl")
    rows[3]["kind"] = "tool.call.edited"
    code, result = verify_json(write_lines(tmp_path / "export.jsonl", rows),
                               "--checkpoints", fixture("checkpoints.json"), *TRUST)
    assert code == 1
    assert result["chain"]["status"] == "fail"
    assert "sequence 4" in result["chain"]["detail"]
    assert statuses(result, "kept") == []
    assert "fail" in statuses(result, "chain_match")


def test_broken_file_export_still_reports_kept_checkpoints_missing(tmp_path):
    rows = read_lines("chain.jsonl")
    del rows[1]
    rows[4]["kind"] = "tool.call.edited"
    code, result = verify_json(write_lines(tmp_path / "chain.jsonl", rows),
                               "--checkpoints", fixture("checkpoints.json"), *TRUST)
    assert code == 1
    assert result["chain"]["status"] == "fail"
    kept = [c for c in result["checks"] if c["check"] == "kept"]
    assert [(c["sequence_num"], c["status"]) for c in kept] == [(6, "fail")]


def test_checkpoints_signatures_and_stamps_ok():
    code, result = verify_json(fixture("chain.jsonl"), "--checkpoints", fixture("checkpoints.json"), *TRUST)
    assert code == 0
    assert result["verdict"] == "ok"
    assert statuses(result, "signature") == ["ok"] * 4
    assert statuses(result, "chain_match") == ["ok"] * 4
    assert statuses(result, "timestamp") == ["ok"] * 4
    assert result["anchors"] == [anchor(3), anchor(6)]


def test_pem_pubkey_ok():
    result = verify(fixture("chain.jsonl"), "--pubkey", fixture("test-pubkey.pem"),
                    "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert result.returncode == 0, result.stdout
    assert "VERDICT: OK" in result.stdout


def test_wrong_key_fails():
    code, result = verify_json(fixture("chain.jsonl"), "--pubkey", fixture("other-pubkey.pem"),
                               "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert code == 1
    assert statuses(result, "signature") == ["fail", "fail"]
    assert result["anchors"] == []


def test_forged_signature_fails(tmp_path):
    rows = read_lines("chain.jsonl")
    rows[0]["checkpoint"]["signed_at"] = "2026-01-01T00:00:00.000000Z"
    code, result = verify_json(write_lines(tmp_path / "chain.jsonl", rows), *TRUST)
    assert code == 1
    assert statuses(result, "signature") == ["fail", "ok"]


def test_missing_stamp_with_tsa_ca_fails(tmp_path):
    rows = read_lines("chain.jsonl")
    rows[0]["checkpoint"]["timestamps"] = []
    code, result = verify_json(write_lines(tmp_path / "chain.jsonl", rows), *TRUST)
    assert code == 1
    assert statuses(result, "signature") == ["ok", "ok"]
    assert statuses(result, "timestamp") == ["fail", "ok"]


def test_late_stamp_fails():
    code, result = verify_json(fixture("chain.jsonl"), *TRUST, "--max-stamp-delay", "0")
    assert code == 1
    assert statuses(result, "timestamp") == ["fail", "fail"]
    assert "more than --max-stamp-delay" in " ".join(c["detail"] for c in result["checks"])


def test_stamp_from_another_ca_fails(tmp_path):
    key, ca = tmp_path / "ca.key", tmp_path / "ca.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", key, "-out", ca, "-subj", "/CN=another test CA", "-days", "1"],
                   capture_output=True, check=True)
    code, result = verify_json(fixture("chain.jsonl"), "--pubkey", fixture("test-keys.json"), "--tsa-ca", str(ca))
    assert code == 1
    assert statuses(result, "timestamp") == ["fail", "fail"]


def test_skipped_check_is_incomplete():
    result = verify(fixture("chain.jsonl"), "--pubkey", fixture("test-keys.json"))
    assert result.returncode == 2
    assert "SKIP: checkpoint 3 (export) timestamp" in result.stdout
    assert "VERDICT: INCOMPLETE" in result.stdout


def test_no_pubkey_is_incomplete():
    code, result = verify_json(fixture("chain.jsonl"), "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert code == 2
    assert statuses(result, "signature") == ["skip", "skip"]


def test_range_needs_anchor():
    result = verify(fixture("range.jsonl"))
    assert result.returncode == 1
    assert "pass --anchor 3:HASH" in result.stdout


def test_range_with_anchor_ok():
    result = verify(fixture("range.jsonl"), "--anchor", anchor(3))
    assert result.returncode == 0, result.stdout
    assert "sequences 4 to 8 after anchor 3" in result.stdout


def test_range_with_anchor_and_checkpoints_ok():
    code, result = verify_json(fixture("range.jsonl"), "--anchor", anchor(3), "--full",
                               "--checkpoints", fixture("checkpoints.json"), *TRUST)
    assert code == 0, result
    assert statuses(result, "chain_match") == ["ok", "ok"]


def test_range_wrong_anchor_fails():
    result = verify(fixture("range.jsonl"), "--anchor", anchor(2).replace("2:", "3:"))
    assert result.returncode == 1
    assert "does not link to the event before it" in result.stdout


def test_range_anchor_wrong_sequence_fails():
    result = verify(fixture("range.jsonl"), "--anchor", anchor(3).replace("3:", "2:"))
    assert result.returncode == 1


def test_bad_invocation_exits_1():
    result = verify()
    assert result.returncode == 1
    assert "usage:" in result.stderr


def redact(row: dict) -> dict:
    return {k: row[k] for k in ("sequence_num", "prev_hash", "event_hash")} | {"redacted": True}


def test_stripped_checkpoint_lines_fail_without_checkpoint_options(tmp_path):
    rows = [r for r in read_lines("chain.jsonl") if "checkpoint" not in r]
    assert trailer(rows)["checkpoints"] == 2
    result = verify(write_lines(tmp_path / "stripped.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == "FAIL: trailer does not match the 0 checkpoints read\n"


def test_redacted_line_incomplete(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2])
    trailer(rows)["redacted"] = 1
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows))
    assert result.returncode == 2, result.stdout
    assert result.stdout.startswith("INCOMPLETE: 8 events")
    assert result.stdout.endswith(
        ", 1 redacted: content and AI system not checked; --allow-redacted 1 accepts them\n"
    )


def test_redacted_line_allowed_ok(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2])
    trailer(rows)["redacted"] = 1
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows), "--allow-redacted", "1")
    assert result.returncode == 0, result.stdout
    assert result.stdout.startswith("OK: 8 events")
    assert result.stdout.endswith(", 1 redacted: content and AI system not checked\n")


def test_redacted_line_with_full_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2])
    trailer(rows)["redacted"] = 1
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows), "--full")
    assert result.returncode == 1
    assert result.stdout == "FAIL: sequence 3: redacted, and --full allows none\n"


def test_redacted_line_uncounted_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2])
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == "FAIL: trailer does not match the 1 redacted events read\n"


def test_redacted_line_with_extra_key_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2]) | {"kind": rows[2]["kind"]}
    trailer(rows)["redacted"] = 1
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == "FAIL: sequence 3: unexpected fields ['kind']\n"


def test_redacted_line_not_true_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2]) | {"redacted": 1}
    trailer(rows)["redacted"] = 1
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == "FAIL: sequence 3: unexpected fields []\n"


def test_redacted_line_with_another_hash_fails(tmp_path):
    rows = read_lines("export.jsonl")
    rows[2] = redact(rows[2]) | {"event_hash": "0" * 64}
    trailer(rows)["redacted"] = 1
    result = verify(write_lines(tmp_path / "redacted.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == "FAIL: sequence 4: does not link to the event before it\n"


def test_http_trailer_ok():
    rows = read_lines("export.jsonl")
    assert set(trailer(rows)) == {"tenant_id", "count", "from_seq", "to_seq", "anchor", "redacted"}
    assert verify(fixture("export.jsonl")).returncode == 0


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"from_seq": 2}, "trailer range starts at 2, the events at 1"),
        ({"to_seq": 7}, "trailer range ends at 7, the events at 8"),
        ({"from_seq": "1"}, "trailer from_seq must be an integer"),
        ({"to_seq": 8.0}, "trailer to_seq must be an integer"),
        ({"redacted": True}, "trailer redacted must be an integer"),
        ({"redacted": 1}, "trailer does not match the 0 redacted events read"),
        ({"anchor": {"sequence_num": 0, "event_hash": "0" * 64}}, "trailer states an anchor: pass --anchor"),
        ({"count": 9}, "trailer does not match the 8 events read"),
        ({"checkpoints": 0}, "trailer is neither a file export's nor an HTTP export's"),
        ({"version": 2}, "trailer is neither a file export's nor an HTTP export's"),
        ({"tenant_id": "0193e5a0-0000-7000-8000-000000000009"},
         "trailer tenant is not 0193e5a0-0000-7000-8000-000000000001"),
    ],
)
def test_http_trailer_mismatch_fails(tmp_path, change, message):
    rows = read_lines("export.jsonl")
    trailer(rows).update(change)
    result = verify(write_lines(tmp_path / "export.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == f"FAIL: {message}\n"


def test_http_trailer_anchor_not_the_given_one_fails(tmp_path):
    rows = read_lines("range.jsonl")
    trailer(rows)["anchor"]["event_hash"] = "0" * 64
    result = verify(write_lines(tmp_path / "range.jsonl", rows), "--anchor", anchor(3))
    assert result.returncode == 1
    assert result.stdout.startswith("FAIL: trailer anchor ")
    assert result.stdout.endswith(" is not the anchor given\n")


@pytest.mark.parametrize("code", ["export_interrupted", "key_revoked", "export_timeout"])
def test_error_line_fails(tmp_path, code):
    rows = read_lines("export.jsonl")[:5] + [{"error": code}]
    result = verify(write_lines(tmp_path / "failed.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == f"FAIL: the export ended with an error: {code}\n"


def test_error_line_fails_with_checkpoint_options(tmp_path):
    rows = read_lines("export.jsonl")[:5] + [{"error": "key_revoked"}]
    code, result = verify_json(write_lines(tmp_path / "failed.jsonl", rows), *TRUST)
    assert code == 1
    assert result["chain"]["detail"] == "the export ended with an error: key_revoked"


def only_trailer(name: str, **change) -> list[dict]:
    rows = read_lines(name)
    return [{"trailer": trailer(rows) | {"count": 0} | change}]


def test_stripped_http_export_fails(tmp_path):
    result = verify(write_lines(tmp_path / "stripped.jsonl", only_trailer("export.jsonl")))
    assert result.returncode == 1
    assert result.stdout == "FAIL: trailer range 1 to 8 holds 8 events, not the 0 read\n"


def test_stripped_http_range_fails(tmp_path):
    result = verify(write_lines(tmp_path / "stripped.jsonl", only_trailer("range.jsonl")), "--anchor", anchor(3))
    assert result.returncode == 1
    assert result.stdout == "FAIL: trailer range 4 to 8 holds 5 events, not the 0 read\n"


def test_empty_chain_http_export_ok(tmp_path):
    result = verify(write_lines(tmp_path / "empty.jsonl", only_trailer("export.jsonl", to_seq=0)))
    assert result.returncode == 0, result.stdout
    assert result.stdout.startswith("OK: 0 events, tenant 0193e5a0-0000-7000-8000-000000000001, head ")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"from_seq": 5, "to_seq": 3}, "trailer range 5 to 3 is not a range"),
        ({"from_seq": 0, "to_seq": 0}, "trailer range 0 to 0 is not a range"),
        ({"from_seq": 2, "to_seq": 1}, "trailer range 2 to 1 is not a range"),
    ],
)
def test_http_trailer_not_a_range_fails(tmp_path, change, message):
    result = verify(write_lines(tmp_path / "bad.jsonl", only_trailer("export.jsonl", **change)))
    assert result.returncode == 1
    assert result.stdout == f"FAIL: {message}\n"


@pytest.mark.parametrize("name", ["from_seq", "to_seq"])
def test_http_trailer_half_a_range_fails(tmp_path, name):
    rows = read_lines("export.jsonl")
    del trailer(rows)[name]
    result = verify(write_lines(tmp_path / "half.jsonl", rows))
    assert result.returncode == 1
    assert result.stdout == "FAIL: trailer is neither a file export's nor an HTTP export's\n"


def test_scoped_range_with_redacted_lines_ok(tmp_path):
    rows = read_lines("range.jsonl")
    rows[0] = redact(rows[0])
    rows[2] = redact(rows[2])
    trailer(rows)["redacted"] = 2
    result = verify(write_lines(tmp_path / "scoped.jsonl", rows), "--anchor", anchor(3), "--allow-redacted", "2")
    assert result.returncode == 0, result.stdout
    assert result.stdout.endswith(", sequences 4 to 8 after anchor 3, 2 redacted: content and AI system not checked\n")
