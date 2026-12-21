from __future__ import annotations

import json
import os
import subprocess
import sys

from conftest import PACK, ROOT, fixture, run, verify

MINE = ("--pubkey", fixture("test-pubkey.pem"), "--tsa-ca", fixture("test-tsa-ca.pem"))


def build(out, *extra: str) -> subprocess.CompletedProcess:
    return run(PACK, "build", "--export", fixture("chain.jsonl"), "--out", str(out),
               "--checkpoints", fixture("checkpoints.json"), "--pubkey", fixture("test-keys.json"),
               "--tsa-ca", fixture("test-tsa-ca.pem"), *extra)


def test_build_then_check_ok(tmp_path):
    out = tmp_path / "pack"
    built = build(out, "--zip")
    assert built.returncode == 0, built.stdout
    assert (tmp_path / "pack.zip").is_file()
    for rel in ("evidence/chain.jsonl", "evidence/checkpoints-1.json", "evidence/tokens/checkpoint-3-1.tsr",
                "verification.json", "report.html", "manifest.json", "SHA256SUMS"):
        assert (out / rel).is_file(), rel
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["format"] == "vitnum-evidence-pack-1"
    assert manifest["verdict"] == "ok"
    sums = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=out, capture_output=True, text=True, check=False)
    assert sums.returncode == 0, sums.stdout
    checked = run(PACK, "check", str(out), *MINE)
    assert checked.returncode == 0, checked.stdout
    assert "VERDICT: OK, pack intact" in checked.stdout
    assert "WARNING" not in checked.stdout


def test_check_refuses_without_own_pubkey(tmp_path):
    out = tmp_path / "pack"
    assert build(out).returncode == 0
    checked = run(PACK, "check", str(out), "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert checked.returncode == 1
    assert "--pubkey" in checked.stderr


def test_check_refuses_without_own_tsa_ca(tmp_path):
    out = tmp_path / "pack"
    assert build(out).returncode == 0
    checked = run(PACK, "check", str(out), "--pubkey", fixture("test-pubkey.pem"))
    assert checked.returncode == 1
    assert "--tsa-ca" in checked.stderr


def test_check_uses_recipient_keys_not_the_packs(tmp_path):
    out = tmp_path / "pack"
    assert build(out).returncode == 0
    checked = run(PACK, "check", str(out), "--pubkey", fixture("other-pubkey.pem"),
                  "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert checked.returncode == 1
    assert "WARNING: the pack's public keys are not yours" in checked.stdout


def test_changed_pack_fails(tmp_path):
    out = tmp_path / "pack"
    assert build(out).returncode == 0
    path = out / "evidence" / "chain.jsonl"
    data = path.read_bytes()
    path.write_bytes(data.replace(b'"count":8', b'"count":9'))
    checked = run(PACK, "check", str(out), *MINE)
    assert checked.returncode == 1
    assert checked.stdout == ("FAIL: evidence/chain.jsonl: sha256 does not match the manifest\n"
                              "VERDICT: FAIL, the pack was changed after it was built\n")


def test_range_pack_takes_the_anchor_from_the_recipient(tmp_path):
    anchor = next(line for line in verify(fixture("chain.jsonl"), "--pubkey", fixture("test-keys.json"))
                  .stdout.splitlines() if line.startswith("ANCHOR: 3:")).removeprefix("ANCHOR: ")
    out = tmp_path / "pack"
    built = run(PACK, "build", "--export", fixture("range.jsonl"), "--out", str(out), "--anchor", anchor,
                "--checkpoints", fixture("checkpoints.json"), "--pubkey", fixture("test-keys.json"),
                "--tsa-ca", fixture("test-tsa-ca.pem"))
    assert built.returncode == 0, built.stdout
    assert run(PACK, "check", str(out), *MINE).returncode == 1
    checked = run(PACK, "check", str(out), *MINE, "--anchor", anchor)
    assert checked.returncode == 0, checked.stdout


def test_fixtures_regenerate(tmp_path):
    made = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tests", "make_fixtures.py"), str(tmp_path)],
                          capture_output=True, text=True, check=False)
    assert made.returncode == 0, made.stderr
    for name in ("chain.jsonl", "checkpoints.json", "export.jsonl", "range.jsonl", "test-keys.json",
                 "test-pubkey.pem", "other-pubkey.pem", "test-tsa-ca.pem"):
        assert (tmp_path / name).is_file(), name
    assert not [n for n in os.listdir(tmp_path) if n.endswith(".key")]
    result = verify(str(tmp_path / "chain.jsonl"), "--checkpoints", str(tmp_path / "checkpoints.json"),
                    "--pubkey", str(tmp_path / "test-keys.json"), "--tsa-ca", str(tmp_path / "test-tsa-ca.pem"))
    assert result.returncode == 0, result.stdout
