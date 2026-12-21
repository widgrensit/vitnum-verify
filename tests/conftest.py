from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
VERIFIER = os.path.join(ROOT, "verify_chain.py")
PACK = os.path.join(ROOT, "evidence_pack.py")
OTLP = os.path.join(ROOT, "otlp_commitment.py")


def fixture(name: str) -> str:
    return os.path.join(FIXTURES, name)


def run(script: str, *args: str, **opts) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", script, *args], capture_output=True, text=True, check=False, **opts)


def verify(*args: str, **opts) -> subprocess.CompletedProcess:
    return run(VERIFIER, *args, **opts)


def verify_json(*args: str, **opts) -> tuple[int, dict]:
    result = verify(*args, "--json", **opts)
    return result.returncode, json.loads(result.stdout)


def read_lines(name: str) -> list[dict]:
    with open(fixture(name), encoding="utf-8") as f:
        return [json.loads(raw) for raw in f if raw.strip()]


def write_lines(path, rows: list[dict]) -> str:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n")
    return str(path)


@pytest.fixture(scope="session")
def vc():
    spec = importlib.util.spec_from_file_location("verify_chain", VERIFIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
