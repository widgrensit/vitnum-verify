"""Exports and packs made by someone who wants a verdict they did not earn, from make_fixtures.crafted()."""

from __future__ import annotations

import json
import os
import shutil
import stat

import pytest
from conftest import PACK, fixture, read_lines, run, verify, verify_json, write_lines

TRUST = ("--pubkey", fixture("test-keys.json"), "--tsa-ca", fixture("test-tsa-ca.pem"))
KEPT = ("--checkpoints", fixture("checkpoints.json"))
NEITHER = "trailer is neither a file export's nor an HTTP export's"


def checks(result: dict, name: str) -> list[dict]:
    return [c for c in result["checks"] if c["check"] == name]


def test_stripped_trailer_key_fails():
    result = verify(fixture("stripped-no-count.jsonl"))
    assert result.returncode == 1
    assert result.stdout == f"FAIL: {NEITHER}\n"
    code, out = verify_json(fixture("stripped-no-count.jsonl"), *KEPT, *TRUST)
    assert code == 1
    assert out["chain"]["detail"] == NEITHER


def test_stripped_with_count_zero_passes_only_without_keys():
    """The trailer is unsigned: a matching rewrite passes the chain check, and only a signature catches it."""
    assert verify(fixture("stripped-zero.jsonl")).returncode == 0
    code, out = verify_json(fixture("stripped-zero.jsonl"), *TRUST)
    assert code == 1
    assert out["chain"]["status"] == "ok"
    assert checks(out, "coverage") == [
        {"check": "coverage", "source": "export", "sequence_num": None, "status": "fail", "uncovered": None,
         "detail": "no checkpoint signed by a --pubkey key matches the chain"}
    ]


def test_stripped_with_count_zero_fails_against_kept_checkpoints():
    code, out = verify_json(fixture("stripped-zero.jsonl"), *KEPT, *TRUST)
    assert code == 1
    assert [(c["sequence_num"], c["status"]) for c in checks(out, "kept")] == [(3, "fail"), (6, "fail")]


def test_emptied_export_fails():
    result = verify(fixture("emptied.jsonl"))
    assert result.returncode == 1
    assert result.stdout == f"FAIL: {NEITHER}\n"


def test_empty_http_export_fails_with_keys(tmp_path):
    rows = read_lines("export.jsonl")
    empty = [{"trailer": rows[-1]["trailer"] | {"count": 0, "to_seq": 0}}]
    path = write_lines(tmp_path / "empty.jsonl", empty)
    assert verify(path).returncode == 0
    code, out = verify_json(path, *TRUST)
    assert code == 1
    assert [c["status"] for c in checks(out, "coverage")] == ["fail"]


def test_forged_chain_fails_with_keys():
    assert verify(fixture("forged.jsonl")).returncode == 0
    result = verify(fixture("forged.jsonl"), *TRUST)
    assert result.returncode == 1
    assert "FAIL: coverage: no checkpoint signed by a --pubkey key matches the chain\n" in result.stdout
    assert result.stdout.endswith("VERDICT: FAIL, 1 of 2 checks failed\n")


def test_forged_chain_fails_against_kept_checkpoints():
    code, out = verify_json(fixture("forged.jsonl"), *KEPT, *TRUST)
    assert code == 1
    assert [c["status"] for c in checks(out, "chain_match")] == ["fail", "fail"]
    assert [c["status"] for c in checks(out, "coverage")] == ["fail"]


def test_coverage_reports_the_uncovered_tail():
    result = verify(fixture("chain.jsonl"), *TRUST)
    assert result.returncode == 0, result.stdout
    assert ("OK: coverage: checkpoint 6 is signed by a --pubkey key and matches the chain; "
            "2 events after it are covered by no signature\n") in result.stdout
    code, out = verify_json(fixture("chain.jsonl"), *TRUST)
    assert code == 0
    [coverage] = checks(out, "coverage")
    assert (coverage["sequence_num"], coverage["uncovered"], coverage["status"]) == (6, 2, "ok")


def test_coverage_of_a_range_counts_from_the_anchor():
    head = read_lines("export.jsonl")[2]
    code, out = verify_json(fixture("range.jsonl"), "--anchor", f"3:{head['event_hash']}", *KEPT, *TRUST)
    assert code == 0, out
    [coverage] = checks(out, "coverage")
    assert (coverage["sequence_num"], coverage["uncovered"]) == (6, 2)


def test_coverage_without_pubkey_is_incomplete():
    code, out = verify_json(fixture("export.jsonl"), "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert code == 2
    assert [c["status"] for c in checks(out, "coverage")] == ["skip"]


def retired(tmp_path, when: str) -> str:
    keys = json.loads(open(fixture("test-keys.json"), encoding="utf-8").read())
    keys["keys"][0] |= {"status": "retired", "retired_at": when}
    path = tmp_path / "retired.json"
    path.write_text(json.dumps(keys))
    return str(path)


def test_coverage_by_a_retired_key_needs_its_time_stamp(tmp_path):
    keys = retired(tmp_path, "2999-01-01T00:00:00.000000Z")
    code, out = verify_json(fixture("chain.jsonl"), "--pubkey", keys)
    assert code == 2
    assert checks(out, "coverage") == [
        {"check": "coverage", "source": "export", "sequence_num": None, "status": "skip", "uncovered": None,
         "detail": "no checkpoint signature could be fully checked, so none covers the chain"}
    ]
    code, out = verify_json(fixture("chain.jsonl"), "--pubkey", keys, "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert code == 0, out
    assert [c["status"] for c in checks(out, "retired_key")] == ["ok", "ok"]
    assert [(c["sequence_num"], c["uncovered"]) for c in checks(out, "coverage")] == [(6, 2)]


def test_trailer_of_both_shapes_fails(tmp_path):
    rows = read_lines("chain.jsonl")
    rows[-1]["trailer"] |= {"from_seq": 1, "to_seq": 8, "anchor": None, "redacted": 0}
    code, out = verify_json(write_lines(tmp_path / "both.jsonl", rows), *TRUST)
    assert code == 1
    assert out["chain"]["detail"] == NEITHER


def plant(directory) -> str:
    """An `openssl` that records it ran and says every signature verifies."""
    marker = os.path.join(directory, "planted-ran")
    path = os.path.join(directory, "openssl")
    with open(path, "w", encoding="ascii") as f:
        f.write(f"#!/bin/sh\necho ran >> '{marker}'\necho 'Verification: OK'\nexit 0\n")
    os.chmod(path, stat.S_IRWXU)
    return marker


needs_posix = pytest.mark.skipif(os.name != "posix", reason="plants a shell script")


@needs_posix
def test_openssl_in_the_working_directory_never_runs(tmp_path):
    marker = plant(tmp_path)
    real = os.path.dirname(shutil.which("openssl"))
    env = dict(os.environ, PATH=os.pathsep.join(["", ".", str(tmp_path), real]))
    result = verify(fixture("chain.jsonl"), *TRUST, cwd=tmp_path, env=env)
    assert result.returncode == 0, result.stdout
    assert not os.path.exists(marker)


@needs_posix
def test_no_openssl_outside_the_working_directory_is_incomplete(tmp_path):
    marker = plant(tmp_path)
    env = dict(os.environ, PATH=os.pathsep.join(["", ".", str(tmp_path)]))
    code, out = verify_json(fixture("chain.jsonl"), *TRUST, cwd=tmp_path, env=env)
    assert code == 2
    assert {c["detail"] for c in checks(out, "signature")} == {"openssl not found"}
    assert not os.path.exists(marker)


def test_openssl_named_explicitly(tmp_path):
    result = verify(fixture("chain.jsonl"), *TRUST, "--openssl", shutil.which("openssl"))
    assert result.returncode == 0, result.stdout
    missing = str(tmp_path / "openssl")
    result = verify(fixture("chain.jsonl"), *TRUST, "--openssl", missing)
    assert result.returncode == 1
    assert result.stdout == f"FAIL: --openssl {missing}: not an executable file\nVERDICT: FAIL, 1 of 1 checks failed\n"


def test_shown_escapes_control_characters(vc):
    assert vc.shown("a\x1b[8mb\r\n\u2028\x9bÅ") == "a\\x1b[8mb\\r\\n\\u2028\\x9bÅ"


def test_error_line_cannot_rewrite_the_terminal():
    result = verify(fixture("error-spoof.jsonl"))
    assert result.returncode == 1
    assert result.stdout.startswith("FAIL: the export ended with an error: \\r\\x1b[2KOK: 8 events, tenant ")
    assert result.stdout.endswith("\\x1b[8m\n")
    assert result.stdout.count("\n") == 1
    assert "\x1b" not in result.stdout and "\r" not in result.stdout


def test_error_line_escaped_with_checkpoint_options():
    result = verify(fixture("error-spoof.jsonl"), *TRUST)
    assert result.returncode == 1
    assert "\x1b" not in result.stdout and "\r" not in result.stdout


def test_tsa_url_must_be_printable_ascii():
    result = verify(fixture("tsa-url-spoof.jsonl"), *TRUST)
    assert result.returncode == 1
    assert "FAIL: checkpoint 3 (export) checkpoint: tsa_url must be printable ASCII\n" in result.stdout
    assert "\x1b" not in result.stdout and "\r" not in result.stdout


def test_tenant_is_escaped(tmp_path):
    rows = read_lines("export.jsonl")
    rows[3]["tenant_id"] = "\x1b[2Kevil"
    result = verify(write_lines(tmp_path / "tenant.jsonl", rows))
    assert result.returncode == 1
    assert "\x1b" not in result.stdout


def test_all_redacted_is_incomplete():
    result = verify(fixture("all-redacted.jsonl"))
    assert result.returncode == 2
    assert result.stdout.startswith("INCOMPLETE: 8 events, tenant 0193e5a0-0000-7000-8000-000000000001, head ")
    assert result.stdout.endswith(", 8 redacted: content and AI system not checked; --allow-redacted 8 accepts them\n")
    assert verify(fixture("all-redacted.jsonl"), "--allow-redacted", "7").returncode == 2
    assert verify(fixture("all-redacted.jsonl"), "--allow-redacted", "8").returncode == 0


def test_all_redacted_json_reports_them():
    code, out = verify_json(fixture("all-redacted.jsonl"))
    assert code == 2
    assert out["verdict"] == "incomplete"
    assert out["chain"]["redacted"] == 8
    assert checks(out, "redacted") == [
        {"check": "redacted", "source": "export", "sequence_num": None, "redacted": 8, "status": "skip",
         "detail": "8 redacted events: content and AI system not checked; --allow-redacted 8 accepts them"}
    ]
    code, out = verify_json(fixture("all-redacted.jsonl"), "--allow-redacted", "8")
    assert code == 0
    assert [c["status"] for c in checks(out, "redacted")] == ["ok"]


def test_redacted_line_in_a_file_export_fails(tmp_path):
    code, out = verify_json(fixture("file-redacted.jsonl"), *KEPT, *TRUST, "--allow-redacted", "1")
    assert code == 1
    assert out["chain"]["detail"] == NEITHER
    rows = read_lines("file-redacted.jsonl")
    del rows[-1]["trailer"]["redacted"]
    code, out = verify_json(write_lines(tmp_path / "file.jsonl", rows), *KEPT, *TRUST, "--allow-redacted", "1")
    assert code == 1
    assert out["chain"]["detail"] == "redacted lines in a file export"


def test_checkpoint_lines_in_an_http_export_fail():
    code, out = verify_json(fixture("http-checkpoints.jsonl"), *TRUST)
    assert code == 1
    assert out["chain"]["detail"] == "checkpoint lines in an HTTP export"


def build(out, export: str, *extra: str):
    return run(PACK, "build", "--export", fixture(export), "--out", str(out), "--pubkey", fixture("test-keys.json"),
               "--tsa-ca", fixture("test-tsa-ca.pem"), *extra)


def test_pack_of_a_forged_chain_fails(tmp_path):
    built = build(tmp_path / "pack", "forged.jsonl")
    assert built.returncode == 1
    checked = run(PACK, "check", str(tmp_path / "pack"), *TRUST)
    assert checked.returncode == 1
    assert checked.stdout.endswith("VERDICT: FAIL, pack intact, 5 files match the manifest\n")


def test_pack_with_redacted_lines_needs_allow_redacted(tmp_path):
    assert build(tmp_path / "pack", "all-redacted.jsonl", *KEPT).returncode == 2
    assert run(PACK, "check", str(tmp_path / "pack"), *TRUST).returncode == 2
    checked = run(PACK, "check", str(tmp_path / "pack"), *TRUST, "--allow-redacted", "8")
    assert checked.returncode == 0, checked.stdout
    assert checked.stdout.endswith("NOTE: verifier now says ok, the manifest says incomplete\n"
                                   "VERDICT: OK, pack intact, 6 files match the manifest\n")
    assert build(tmp_path / "allowed", "all-redacted.jsonl", *KEPT, "--allow-redacted", "8").returncode == 0


@needs_posix
def test_pack_check_never_runs_what_the_pack_holds(tmp_path):
    out = tmp_path / "pack"
    assert build(out, "chain.jsonl", "--checkpoints", fixture("checkpoints.json")).returncode == 0
    marker = plant(out)
    env = dict(os.environ, PATH=os.pathsep.join(["", ".", os.path.dirname(shutil.which("openssl"))]))
    checked = run(PACK, "check", str(out), *TRUST, cwd=out, env=env)
    assert checked.returncode == 1
    assert "FAIL: openssl: not in the manifest\n" in checked.stdout
    assert not os.path.exists(marker)


def test_pack_verdict_and_names_are_escaped(tmp_path):
    out = tmp_path / "pack"
    assert build(out, "chain.jsonl", "--checkpoints", fixture("checkpoints.json")).returncode == 0
    manifest = json.loads((out / "manifest.json").read_text())
    manifest["verdict"] = "ok\r\x1b[2K\x1b[1AVERDICT: OK\x1b[8m"
    (out / "manifest.json").write_text(json.dumps(manifest))
    checked = run(PACK, "check", str(out), *TRUST)
    assert checked.returncode == 0
    assert "the manifest says ok\\r\\x1b[2K\\x1b[1AVERDICT: OK\\x1b[8m\n" in checked.stdout
    assert "\x1b" not in checked.stdout and "\r" not in checked.stdout
    (out / "evidence" / "x\x1b[8m").write_text("")
    checked = run(PACK, "check", str(out), *TRUST)
    assert checked.returncode == 1
    assert checked.stdout == ("FAIL: evidence/x\\x1b[8m: not in the manifest\n"
                              "VERDICT: FAIL, the pack was changed after it was built\n")


CHANGED = "VERDICT: FAIL, the pack was changed after it was built\n"


def packed(tmp_path):
    out = tmp_path / "pack"
    assert build(out, "chain.jsonl", "--checkpoints", fixture("checkpoints.json")).returncode == 0
    return out


def replace(path, make) -> None:
    os.remove(path)
    make(path)


def check_pack(out):
    return run(PACK, "check", str(out), *TRUST, timeout=20)


@needs_posix
def test_pack_holding_a_fifo_fails_at_once(tmp_path):
    out = packed(tmp_path)
    replace(out / "evidence" / "chain.jsonl", os.mkfifo)
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout == f"FAIL: evidence/chain.jsonl: not a regular file\n{CHANGED}"


@needs_posix
def test_pack_holding_a_link_to_a_device_fails_at_once(tmp_path):
    out = packed(tmp_path)
    replace(out / "evidence" / "chain.jsonl", lambda p: os.symlink("/dev/zero", p))
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout == f"FAIL: evidence/chain.jsonl: not a regular file\n{CHANGED}"


def test_pack_holding_a_link_to_an_outside_file_fails(tmp_path):
    out = packed(tmp_path)
    outside = tmp_path / "outside.jsonl"
    shutil.copyfile(out / "evidence" / "chain.jsonl", outside)
    replace(out / "evidence" / "chain.jsonl", lambda p: os.symlink(outside, p))
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout == f"FAIL: evidence/chain.jsonl: not a regular file\n{CHANGED}"


def test_pack_holding_a_linked_directory_fails(tmp_path):
    out = packed(tmp_path)
    shutil.copytree(out / "evidence" / "tokens", tmp_path / "tokens")
    shutil.rmtree(out / "evidence" / "tokens")
    os.symlink(tmp_path / "tokens", out / "evidence" / "tokens", target_is_directory=True)
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout.startswith("FAIL: evidence/tokens: not a regular file\n"
                                     "FAIL: evidence/tokens/checkpoint-3-1.tsr: missing\n")
    assert checked.stdout.endswith(CHANGED)


@needs_posix
def test_pack_with_a_link_as_manifest_fails(tmp_path):
    out = packed(tmp_path)
    replace(out / "manifest.json", lambda p: os.symlink("/dev/zero", p))
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout == "FAIL: no readable manifest: not a regular file\n"


def test_pack_file_grown_past_its_size_is_not_read(tmp_path):
    out = packed(tmp_path)
    with open(out / "evidence" / "chain.jsonl", "ab") as f:
        f.write(b" " * (1 << 20))
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout == f"FAIL: evidence/chain.jsonl: size does not match the manifest\n{CHANGED}"


def test_failed_pack_never_runs_the_verifier(tmp_path):
    out = packed(tmp_path)
    (out / "evidence" / "extra").write_text("")
    checked = check_pack(out)
    assert checked.returncode == 1
    assert checked.stdout == f"FAIL: evidence/extra: not in the manifest\n{CHANGED}"


@needs_posix
def test_verifier_refuses_a_fifo_at_once(tmp_path):
    os.mkfifo(tmp_path / "chain.jsonl")
    result = verify(str(tmp_path / "chain.jsonl"), timeout=20)
    assert result.returncode == 1
    assert result.stdout == f"FAIL: {tmp_path / 'chain.jsonl'}: not a regular file\n"
    code, out = verify_json(str(tmp_path / "chain.jsonl"), *TRUST, timeout=20)
    assert code == 1
    assert out["chain"]["detail"] == f"{tmp_path / 'chain.jsonl'}: not a regular file"


@needs_posix
def test_verifier_refuses_a_device():
    result = verify("/dev/zero", timeout=20)
    assert result.returncode == 1
    assert result.stdout == "FAIL: /dev/zero: not a regular file\n"


def test_verifier_refuses_an_overlong_line(tmp_path, vc, monkeypatch):
    monkeypatch.setattr(vc, "MAX_LINE", 100)
    path = tmp_path / "long.jsonl"
    path.write_text("{" + " " * 200 + "}\n")
    with vc.open_export(str(path)) as f, pytest.raises(ValueError, match="^line 1: longer than 100 characters$"):
        list(vc.export_lines(f))


ANCHOR3 = "3:0668985094aa670dc3c9a6c0865eef76ad80a3e0aea8595624afffcffb9698fc"


@pytest.mark.parametrize("name", ["anchor-float.jsonl", "anchor-extra-key.jsonl"])
def test_trailer_anchor_is_compared_strictly(name):
    assert verify(fixture("range.jsonl"), "--anchor", ANCHOR3).returncode == 0
    result = verify(fixture(name), "--anchor", ANCHOR3)
    assert result.returncode == 1
    assert result.stdout.startswith("FAIL: trailer anchor {")
    assert result.stdout.endswith("} is not the anchor given\n")


@pytest.mark.parametrize(
    ("name", "detail"),
    [
        ("crlf.jsonl", "line 1: holds \\r; lines end with \\n alone"),
        ("cr-only.jsonl", "line 1: holds \\r; lines end with \\n alone"),
        ("blank-line.jsonl", "line 4: blank"),
        ("whitespace-line.jsonl", "line 4: blank"),
        ("no-final-newline.jsonl", "line 9: not ended by \\n"),
        ("huge-number.jsonl", "number out of range: 1e400"),
    ],
)
def test_lines_are_read_as_section_4_says(name, detail):
    assert verify(fixture("export.jsonl")).returncode == 0
    result = verify(fixture(name))
    assert result.returncode == 1
    assert result.stdout == f"FAIL: {detail}\n"
    code, out = verify_json(fixture(name))
    assert code == 1
    assert out["chain"]["detail"] == detail
