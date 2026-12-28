"""Envelope version 2 and the source rules of section 3.1: numbered sends, gaps and what a source may not do."""

from __future__ import annotations

import hashlib
import json
import random
import time

import pytest
from conftest import read_lines, verify, verify_json, write_lines

SOURCE = "abcdefghijklmnopqrstuvwxyz"
OTHER = "zyxwvutsrqponmlkjihgfedcba"
SYSTEM = "0193e5a0-0000-7000-8000-000000000009"


def base() -> list[dict]:
    return [r for r in read_lines("export.jsonl") if "trailer" not in r]


def chain(vc, rows: list[dict]) -> list[dict]:
    """The rows renumbered from 1 and linked again, as vitnum would have written them."""
    out, prev = [], vc.GENESIS
    for seq, row in enumerate(rows, 1):
        row = dict(row, sequence_num=seq, prev_hash=prev.hex())
        digest = None if row["payload_hash"] is None else bytes.fromhex(row["payload_hash"])
        prev = vc.event_hash(row, digest, prev)
        out.append(dict(row, event_hash=prev.hex()))
    return out


def numbered(numbers: list[int | None], source: str = SOURCE) -> list[dict]:
    """The fixture's events as version 2, the i-th sent by `source` as number numbers[i]."""
    rows = base()
    return [
        dict(row, hash_version=2, source=None if n is None else source, source_seq=n)
        for row, n in zip(rows, numbers + [None] * (len(rows) - len(numbers)), strict=True)
    ]


def export(tmp_path, vc, rows: list[dict], name: str = "v2.jsonl") -> str:
    rows = chain(vc, rows)
    tenant = rows[0]["tenant_id"]
    trailer = {"tenant_id": tenant, "count": len(rows), "checkpoints": 0}
    return write_lines(tmp_path / name, [*rows, {"trailer": trailer}])


def unhashed(tmp_path, rows: list[dict]) -> str:
    """Rows that fail before any hash is checked, so none needs to be right."""
    rows = [dict(r, prev_hash="0" * 64, event_hash="0" * 64) for r in rows]
    return write_lines(tmp_path / "unhashed.jsonl", [*rows, trailer_of(rows)])


def trailer_of(rows: list[dict]) -> dict:
    return {"trailer": {"tenant_id": rows[0]["tenant_id"], "count": len(rows), "checkpoints": 0}}


def sources(path: str) -> dict:
    code, out = verify_json(path)
    [check] = [c for c in out["checks"] if c["check"] == "sources"]
    return {"code": code, "verdict": out["verdict"], **check}


def test_known_vectors(vc):
    """The version 2 vectors vitnum's Erlang tests pin, so both hash the source the same way."""
    row = {
        "hash_version": 2,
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
        "source": None,
        "source_seq": None,
    }
    payload = hashlib.sha256('{"name":"Åsa"}'.encode()).digest()
    assert vc.event_hash(row, payload, vc.GENESIS).hex() == (
        "3896af15d8c21fb4b4bc5fe962bfb3cb0e8221055c3b662e72e9f1b7b0422604"
    )
    sent = {**row, "source": SOURCE, "source_seq": 42}
    assert vc.event_hash(sent, payload, vc.GENESIS).hex() == (
        "f3b479f8b89ef2b2dc64fc531683add2339ee7970d19bb8af948932f819c23ee"
    )


def test_full_event_without_stored_payload_is_ok(tmp_path, vc):
    rows = base()
    rows[0] = dict(rows[0], payload=None)
    path = export(tmp_path, vc, rows)
    result = verify(path)
    assert result.returncode == 0, result.stdout
    assert result.stdout.startswith("OK: 8 events")


def test_numbered_in_any_order_is_ok(tmp_path, vc):
    path = export(tmp_path, vc, numbered([2, 1, 3, 5, 4, 6, 8, 7]))
    result = verify(path)
    assert result.returncode == 0, result.stdout
    assert result.stdout.startswith("OK: 8 events")
    assert result.stdout.endswith(", 1 sources\n")
    found = sources(path)
    assert (found["code"], found["status"], found["detail"]) == (0, "ok", "1 sources, no gaps")
    [summary] = found["sources"]
    rows = base()
    assert summary == {"source": SOURCE, "ai_system_id": rows[0]["ai_system_id"], "from": 1, "highest": 8,
                       "last_at": rows[6]["occurred_at"], "closed": False, "missing": 0, "gap_count": 0,
                       "gaps": []}


def test_events_without_a_source_are_not_counted(tmp_path, vc):
    path = export(tmp_path, vc, numbered([None] * 8))
    result = verify(path)
    assert result.returncode == 0, result.stdout
    assert "sources" not in result.stdout
    code, out = verify_json(path)
    assert code == 0
    assert [c for c in out["checks"] if c["check"] == "sources"] == []


def test_version_1_then_2_is_ok(tmp_path, vc):
    rows = numbered([None, None, None, 1, 2, 3])
    rows[:3] = base()[:3]
    assert verify(export(tmp_path, vc, rows)).returncode == 0


def test_version_going_down_fails(tmp_path, vc):
    rows = numbered([1, 2, 3])
    rows[5] = base()[5]
    result = verify(export(tmp_path, vc, rows))
    assert result.returncode == 1
    assert "hash version went down to 1" in result.stdout


def test_a_gap_is_incomplete(tmp_path, vc):
    path = export(tmp_path, vc, numbered([1, 2, 4, 7, 8, 9, 10, 11]))
    result = verify(path)
    assert result.returncode == 2
    assert result.stdout.startswith("INCOMPLETE: 8 events")
    assert result.stdout.endswith(f"; source {SOURCE} (AI system {base()[0]['ai_system_id']}) misses 3: 3, 5-6\n")
    found = sources(path)
    assert (found["code"], found["verdict"], found["status"]) == (2, "incomplete", "incomplete")
    assert (found["sources"][0]["missing"], found["sources"][0]["gaps"]) == (3, [[3, 3], [5, 6]])


def test_a_missing_first_number_is_a_gap(tmp_path, vc):
    found = sources(export(tmp_path, vc, numbered([2, 3, 4])))
    assert (found["code"], found["sources"][0]["gaps"]) == (2, [[1, 1]])


def test_gap_verdict_in_text(tmp_path, vc):
    path = export(tmp_path, vc, numbered([1, 3]))
    kept = tmp_path / "none.json"
    kept.write_text(json.dumps({"checkpoints": []}), encoding="utf-8")
    result = verify(path, "--checkpoints", str(kept))
    assert "INCOMPLETE: sources: 1 sources, source" in result.stdout
    assert result.stdout.endswith("VERDICT: INCOMPLETE, 1 of 2 checks incomplete or skipped\n")


def test_many_gaps_are_cut_short(tmp_path, vc):
    rows = numbered([1, 3, 5, 7, 9, 11, 13, 15])
    rows += [dict(rows[0], event_id=f"evt-x{n}", source_seq=n) for n in range(17, 61, 2)]
    result = verify(export(tmp_path, vc, rows))
    assert result.returncode == 2
    assert result.stdout.endswith(", 38, 40 and 9 more gaps\n")


def test_two_sources_are_checked_apart(tmp_path, vc):
    rows = numbered([1, 2, 3, 4])
    rows[4:] = [dict(r, source=OTHER, source_seq=n) for r, n in zip(rows[4:], [1, 3, 2, 5], strict=True)]
    found = sources(export(tmp_path, vc, rows))
    assert [(s["source"], s["gaps"]) for s in found["sources"]] == [(SOURCE, []), (OTHER, [[4, 4]])]


def test_a_closed_source_says_so(tmp_path, vc):
    rows = numbered([1, 2, 3])
    rows[2] = dict(rows[2], kind="vitnum.source_closed")
    [summary] = sources(export(tmp_path, vc, rows))["sources"]
    assert summary["closed"] is True


def test_a_number_used_twice_fails(tmp_path, vc):
    result = verify(export(tmp_path, vc, numbered([1, 2, 3, 2])))
    assert result.returncode == 1
    assert result.stdout == "FAIL: sequence 4: source_seq 2 appears twice in its source\n"


def test_a_late_number_used_twice_names_the_second(tmp_path, vc):
    result = verify(export(tmp_path, vc, numbered([5, 1, 3, 1, 2, 4])))
    assert result.returncode == 1
    assert result.stdout == "FAIL: sequence 4: source_seq 1 appears twice in its source\n"


def test_a_source_of_two_ai_systems_fails(tmp_path, vc):
    rows = numbered([1, 2, 3])
    rows[1] = dict(rows[1], ai_system_id=SYSTEM)
    result = verify(export(tmp_path, vc, rows))
    assert result.returncode == 1
    assert f"source {SOURCE} sends for AI system" in result.stdout


@pytest.mark.parametrize(
    ("source", "seq"),
    [
        (SOURCE, None), (None, 1), (SOURCE.upper(), 1), (SOURCE[:-1], 1), (SOURCE + "a", 1),
        ("abcdefghijklmnopqrstuvwxy1", 1), (SOURCE, 0), (SOURCE, 1.0), (SOURCE, True), (SOURCE, "1"), (7, 1),
    ],
)
def test_a_bad_source_fails(tmp_path, vc, source, seq):
    rows = numbered([1])
    rows[0] = dict(rows[0], source=source, source_seq=seq)
    result = verify(unhashed(tmp_path, rows[:1]))
    assert result.returncode == 1
    assert "sequence 1: source" in result.stdout


@pytest.mark.parametrize("version", [1, 2])
def test_source_keys_belong_to_version_2_only(tmp_path, vc, version):
    rows = numbered([1, 2])
    if version == 1:
        rows[0] = dict(rows[0], hash_version=1)
    else:
        rows[0] = {k: v for k, v in rows[0].items() if k not in ("source", "source_seq")}
    result = verify(unhashed(tmp_path, rows))
    assert result.returncode == 1
    assert "sequence 1: unexpected fields ['source', 'source_seq']" in result.stdout


def test_the_hash_binds_the_source(tmp_path, vc):
    rows = chain(vc, numbered([1, 2, 3]))
    rows[1] = dict(rows[1], source_seq=4)
    path = write_lines(tmp_path / "edited.jsonl", [*rows, trailer_of(rows)])
    result = verify(path)
    assert result.returncode == 1
    assert "sequence 2: event hash does not match its fields" in result.stdout


def test_a_range_is_checked_from_its_lowest_number(tmp_path, vc):
    rows = chain(vc, numbered([1, 2, 3, 4, 5, 7, 6, 8]))
    part = rows[3:]
    anchor = f"3:{rows[2]['event_hash']}"
    http = {"tenant_id": part[0]["tenant_id"], "count": 5, "from_seq": 4, "to_seq": 8,
            "anchor": {"sequence_num": 3, "event_hash": rows[2]["event_hash"]}, "redacted": 0}
    path = write_lines(tmp_path / "range.jsonl", [*part, {"trailer": http}])
    code, out = verify_json(path, "--anchor", anchor)
    assert code == 0, out
    [check] = [c for c in out["checks"] if c["check"] == "sources"]
    assert (check["sources"][0]["from"], check["sources"][0]["gaps"]) == (4, [])


def test_an_event_shown_as_redacted_is_a_gap(tmp_path, vc):
    """A read key covers whole AI systems, so its own source's event behind a redacted line is a gap."""
    rows = chain(vc, numbered([1, 2, 3, 4, 5, 6, 7, 8]))
    rows[3] = {"sequence_num": 4, "prev_hash": rows[3]["prev_hash"], "event_hash": rows[3]["event_hash"],
               "redacted": True}
    http = {"tenant_id": rows[0]["tenant_id"], "count": 8, "from_seq": 1, "to_seq": 8, "anchor": None,
            "redacted": 1}
    path = write_lines(tmp_path / "redacted.jsonl", [*rows, {"trailer": http}])
    found = sources(path)
    assert found["sources"][0]["gaps"] == [[4, 4]]
    code, out = verify_json(path, "--allow-redacted", "1")
    assert (code, out["verdict"]) == (2, "incomplete")


def test_runs_match_a_set(vc):
    rng = random.Random(7)
    for _ in range(200):
        kept = [n for n in range(1, 120) if rng.random() < 0.8]
        src = vc.Source(SYSTEM)
        for n in rng.sample(kept, len(kept)):
            src.add(n, "here")
        summary = src.summary(SOURCE, ranged=False)
        missing = [n for n in range(1, kept[-1] + 1) if n not in kept]
        assert [n for a, b in summary["gaps"] for n in range(a, b + 1)] == missing
        assert summary["missing"] == len(missing)
        assert summary["highest"] == kept[-1]


def test_late_numbers_cost_one_sort(vc):
    """Numbers sent highest first must not make each one an insert into the middle of a list."""
    src = vc.Source(SYSTEM)
    top = 400_000
    for n in range(top, 0, -2):
        src.add(n, f"sequence {n}")
    started = time.perf_counter()
    summary = src.summary(SOURCE, ranged=False)
    assert time.perf_counter() - started < 5
    assert (summary["highest"], summary["missing"], summary["gap_count"]) == (top, top // 2, top // 2)
    assert len(summary["gaps"]) == vc.LISTED_GAPS
    assert summary["gaps"][:2] == [[1, 1], [3, 3]]
    src = vc.Source(SYSTEM)
    for n in range(top, 0, -1):
        src.add(n, "first")
    src.add(7, "again")
    with pytest.raises(ValueError, match="^again: source_seq 7 appears twice"):
        src.summary(SOURCE, ranged=False)
