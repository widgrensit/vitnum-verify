#!/usr/bin/env -S python3 -I
"""Build or check a vitnum evidence pack, with no Erlang and no database.

Usage:
  evidence_pack.py build --export CHAIN.jsonl --out DIR [--checkpoints FILE ...]
                         [--pubkey KEYS ...] [--tsa-ca PEM] [--tsa-untrusted PEM]
                         [--tenant UUID] [--anchor SEQ:HASH] [--full] [--allow-redacted N]
                         [--openssl PATH] [--zip]
  evidence_pack.py check DIR --pubkey KEYS [--pubkey KEYS ...] --tsa-ca PEM
                         [--tsa-untrusted PEM] [--tenant UUID] [--anchor SEQ:HASH] [--full]
                         [--allow-redacted N] [--openssl PATH]

build copies the export, the checkpoints you kept, the public keys and the
TSA certificates into DIR/evidence, writes each RFC 3161 token as a DER
file, runs verify_chain.py (from beside this script) on the copies, and
writes its JSON result, an offline HTML report and a manifest with the
SHA-256 of every file and the verdict. --zip also writes DIR.zip.
--anchor, --full, --allow-redacted and --openssl go to the verifier as
they are, for an export of a range from GET /v1/export (the ANCHOR line
verify_chain.py prints for a signed checkpoint is the anchor of a range
that starts after it), one read with a key that covers every AI system,
or one whose redacted lines you accept. check takes them from you again, as it takes the keys. The
verifier runs in an empty temporary directory, given absolute paths, so
nothing in the pack is run.

check recomputes every hash in DIR/manifest.json, reading no file past
the size listed for it, and fails a pack holding a symlink, a FIFO, a
device or any file missing, unlisted or changed before it runs anything
else. Then it reruns the verifier on the packed export and checkpoints
against YOUR public keys and TSA CA, never the ones in the pack, which
anyone building a pack can choose: it prints the key ids and CA
fingerprints it used, and warns when the pack's own copies differ. It
compares the verdict with the manifest's, and prints every text from the
pack with control characters escaped. Exit 0 when
the pack is whole and its verdict is OK; 2 when it is whole and the
verdict is INCOMPLETE (a check was skipped); 1 otherwise. build exits the
same way on its verdict.

Take both scripts from the vitnum-verify repository,
https://github.com/widgrensit/vitnum-verify, not from the pack.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import functools
import hashlib
import html
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

FORMAT = "vitnum-evidence-pack-1"
VERIFIER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify_chain.py")
MAX_TRACES = 500
MAX_NODES = 5000
STATUS = {"ok": 0, "fail": 1, "incomplete": 2}
MAX_MANIFEST = 16 << 20


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def open_regular(path: str):
    """path opened for reading only if it is a regular file and no symlink, so it cannot hang or run on."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("not a regular file")
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def capped_sha256(path: str, size: int) -> str | None:
    """The SHA-256 of path, or None when it holds other than size bytes."""
    digest = hashlib.sha256()
    read = 0
    with open_regular(path) as f:
        while block := f.read(min(1 << 16, size + 1 - read)):
            read += len(block)
            if read > size:
                return None
            digest.update(block)
    return digest.hexdigest() if read == size else None


def entries(root: str) -> tuple[list[str], list[str]]:
    """The pack's regular files, and every other entry (symlink, FIFO, device, socket), as relative paths."""
    regular, other = [], []
    stack = [""]
    while stack:
        rel_dir = stack.pop()
        with os.scandir(os.path.join(root, rel_dir)) as it:
            for entry in it:
                rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                if entry.is_symlink():
                    other.append(rel)
                elif entry.is_dir(follow_symlinks=False):
                    stack.append(rel)
                elif entry.is_file(follow_symlinks=False):
                    regular.append(rel)
                else:
                    other.append(rel)
    return sorted(regular), sorted(other)


def run_verifier(args: list[str]) -> dict:
    """Runs the verifier from an empty directory: every path in args must be absolute."""
    with tempfile.TemporaryDirectory() as empty:
        result = subprocess.run(
            [sys.executable, "-I", VERIFIER, *args, "--json"],
            cwd=empty,
            capture_output=True,
            text=True,
            check=False,
        )
    try:
        return json.loads(result.stdout)
    except ValueError:
        return {"verdict": "fail", "chain": {"status": "fail", "detail": result.stdout + result.stderr}, "checks": []}


def copy_in(src: str, dest_dir: str, name: str) -> str:
    dest = os.path.join(dest_dir, name)
    shutil.copyfile(src, dest)
    os.chmod(dest, 0o600)
    return dest


def read_lines(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            if raw.strip():
                try:
                    rows.append(json.loads(raw))
                except ValueError:
                    continue
    return rows


def build(args) -> int:
    if os.path.exists(args.out):
        print(shown(f"FAIL: {args.out} exists"))
        return 1
    root = os.path.abspath(args.out)
    evidence = os.path.join(root, "evidence")
    os.makedirs(evidence, mode=0o700)
    os.chmod(root, 0o700)
    verify_args = [os.path.join(evidence, "chain.jsonl")]
    copy_in(args.export, evidence, "chain.jsonl")
    if args.system:
        verify_args += ["--system"]
    elif args.tenant:
        verify_args += ["--tenant", args.tenant]
    for i, path in enumerate(args.checkpoints, 1):
        name = f"checkpoints-{i}.json"
        copy_in(path, evidence, name)
        verify_args += ["--checkpoints", os.path.join(evidence, name)]
    for i, path in enumerate(args.pubkey, 1):
        name = f"pubkey-{i}" + (".json" if path.endswith(".json") else ".pem")
        copy_in(path, evidence, name)
        verify_args += ["--pubkey", os.path.join(evidence, name)]
    if args.tsa_ca:
        copy_in(args.tsa_ca, evidence, "tsa-ca.pem")
        verify_args += ["--tsa-ca", os.path.join(evidence, "tsa-ca.pem")]
    if args.tsa_untrusted:
        copy_in(args.tsa_untrusted, evidence, "tsa-untrusted.pem")
        verify_args += ["--tsa-untrusted", os.path.join(evidence, "tsa-untrusted.pem")]
    verify_args += range_args(args)
    rows = read_lines(os.path.join(evidence, "chain.jsonl"))
    result = run_verifier(verify_args)
    write_tokens(rows, evidence)
    with open(os.path.join(root, "verification.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(root, "report.html"), "w", encoding="utf-8") as f:
        f.write(render(rows, result))
    manifest = {
        "format": FORMAT,
        "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": result.get("verdict", "fail"),
        "verifier_sha256": sha256(VERIFIER),
        "files": [
            {"path": rel, "sha256": sha256(os.path.join(root, rel)), "bytes": os.path.getsize(os.path.join(root, rel))}
            for rel in files(root)
        ],
    }
    with open(os.path.join(root, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(root, "SHA256SUMS"), "w", encoding="utf-8") as f:
        own = {"path": "manifest.json", "sha256": sha256(os.path.join(root, "manifest.json"))}
        for entry in manifest["files"] + [own]:
            f.write(f"{entry['sha256']}  {entry['path']}\n")
    if args.zip:
        with zipfile.ZipFile(root + ".zip", "w", zipfile.ZIP_DEFLATED) as z:
            for rel in files(root) + ["manifest.json", "SHA256SUMS"]:
                z.write(os.path.join(root, rel), os.path.join(os.path.basename(root), rel))
    print(shown(f"{manifest['verdict'].upper()}: pack written to {root}"))
    return STATUS.get(manifest["verdict"], 1)


def files(root: str) -> list[str]:
    out = []
    for base, _, names in os.walk(root):
        for name in names:
            rel = os.path.relpath(os.path.join(base, name), root)
            if rel not in ("manifest.json", "SHA256SUMS"):
                out.append(rel.replace(os.sep, "/"))
    return sorted(out)


def write_tokens(rows: list[dict], evidence: str) -> None:
    tokens = os.path.join(evidence, "tokens")
    for row in rows:
        cp = row.get("checkpoint") if isinstance(row, dict) else None
        if not isinstance(cp, dict):
            continue
        seq = cp.get("sequence_num")
        stamps = cp.get("timestamps")
        if type(seq) is not int or seq < 1 or not isinstance(stamps, list):
            continue
        for i, stamp in enumerate(stamps, 1):
            try:
                der = base64.b64decode(stamp["token"], validate=True)
            except (KeyError, TypeError, ValueError):
                continue
            os.makedirs(tokens, mode=0o700, exist_ok=True)
            with open(os.path.join(tokens, f"checkpoint-{seq}-{i}.tsr"), "xb") as f:
                f.write(der)


@functools.cache
def verifier_module():
    spec = importlib.util.spec_from_file_location("verify_chain", VERIFIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def shown(text) -> str:
    return verifier_module().shown(text)


def ca_fingerprints(path: str) -> list[str]:
    with open(path, encoding="utf-8") as f:
        blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", f.read(), re.S)
    return sorted(hashlib.sha256(base64.b64decode("".join(b.split()), validate=True)).hexdigest() for b in blocks)


def trust(root: str, args, listed: dict) -> tuple[list[str], list[str]]:
    """The verifier's arguments from the pack's fixed layout and the recipient's own trust files."""
    vc = verifier_module()
    keys = sorted(vc.load_pubkeys(args.pubkey))
    cas = ca_fingerprints(args.tsa_ca)
    if not cas:
        raise ValueError(f"{args.tsa_ca}: no certificate")
    notes = [f"TRUST: key {k}" for k in keys] + [f"TRUST: TSA CA sha256 {fp}" for fp in cas]
    packed_keys = [
        os.path.join(root, rel) for rel in listed if re.fullmatch(r"evidence/pubkey-[0-9]+\.(pem|json)", rel)
    ]
    try:
        if packed_keys and sorted(vc.load_pubkeys(packed_keys)) != keys:
            notes.append("WARNING: the pack's public keys are not yours; only yours were used")
    except Exception:  # noqa: BLE001 - the pack's copies are only compared, never used
        notes.append("WARNING: the pack's public keys are unreadable; only yours were used")
    try:
        if "evidence/tsa-ca.pem" in listed and ca_fingerprints(os.path.join(root, "evidence", "tsa-ca.pem")) != cas:
            notes.append("WARNING: the pack's TSA CA is not yours; only yours was used")
    except Exception:  # noqa: BLE001 - as above
        notes.append("WARNING: the pack's TSA CA is unreadable; only yours was used")
    kept = sorted((rel for rel in listed if re.fullmatch(r"evidence/checkpoints-[0-9]+\.json", rel)),
                  key=lambda rel: int(re.findall(r"[0-9]+", rel)[0]))
    verify_args = [os.path.join(root, "evidence", "chain.jsonl")]
    for rel in kept:
        verify_args += ["--checkpoints", os.path.join(root, rel)]
    for path in args.pubkey:
        verify_args += ["--pubkey", os.path.abspath(path)]
    verify_args += ["--tsa-ca", os.path.abspath(args.tsa_ca)]
    if args.tsa_untrusted:
        verify_args += ["--tsa-untrusted", os.path.abspath(args.tsa_untrusted)]
    if args.system:
        verify_args += ["--system"]
    elif args.tenant:
        verify_args += ["--tenant", args.tenant]
    return verify_args + range_args(args), notes


def range_args(args) -> list[str]:
    return (
        (["--anchor", args.anchor] if args.anchor else [])
        + (["--full"] if args.full else [])
        + (["--allow-redacted", str(args.allow_redacted)] if args.allow_redacted else [])
        + (["--openssl", os.path.abspath(args.openssl)] if args.openssl else [])
    )


def check(args) -> int:
    root = os.path.abspath(args.dir)
    try:
        with open_regular(os.path.join(root, "manifest.json")) as f:
            text = f.read(MAX_MANIFEST + 1)
        if len(text) > MAX_MANIFEST:
            raise ValueError(f"larger than {MAX_MANIFEST} bytes")
        manifest = verifier_module().parse(text.decode("utf-8"))
    except (OSError, ValueError) as err:
        print(shown(f"FAIL: no readable manifest: {err}"))
        return 1
    try:
        listed = {e["path"]: e["sha256"] for e in manifest["files"]}
        sizes = {e["path"]: e["bytes"] for e in manifest["files"]}
        if not all(type(n) is int and n >= 0 for n in sizes.values()):
            raise TypeError("a file size is not a whole number")
    except (KeyError, TypeError) as err:
        print(shown(f"FAIL: the manifest has no file list: {err}"))
        return 1
    try:
        present, odd = entries(root)
    except OSError as err:
        print(shown(f"FAIL: cannot read the pack: {err}"))
        return 1
    problems = [f"{rel}: not a regular file" for rel in odd]
    for rel, digest in sorted(listed.items()):
        if rel in odd:
            continue
        if rel not in present:
            problems.append(f"{rel}: missing")
            continue
        try:
            found = capped_sha256(os.path.join(root, rel), sizes[rel])
        except (OSError, ValueError) as err:
            problems.append(f"{rel}: {err}")
            continue
        if found is None:
            problems.append(f"{rel}: size does not match the manifest")
        elif found != digest:
            problems.append(f"{rel}: sha256 does not match the manifest")
    for rel in present:
        if rel not in listed and rel not in ("manifest.json", "SHA256SUMS"):
            problems.append(f"{rel}: not in the manifest")
    if problems:
        for line in problems:
            print(shown(f"FAIL: {line}"))
        print("VERDICT: FAIL, the pack was changed after it was built")
        return 1
    try:
        verify_args, notes = trust(root, args, listed)
    except (OSError, ValueError) as err:
        print(shown(f"FAIL: your keys or TSA CA: {err}"))
        return 1
    for line in notes:
        print(shown(line))
    if manifest.get("verifier_sha256") != sha256(VERIFIER):
        print("NOTE: this verify_chain.py is not the one that built the pack")
    result = run_verifier(verify_args)
    verdict = result.get("verdict", "fail")
    if verdict != manifest.get("verdict"):
        print(shown(f"NOTE: verifier now says {verdict}, the manifest says {manifest.get('verdict')}"))
    print(shown(f"VERDICT: {verdict.upper()}, pack intact, {len(listed)} files match the manifest"))
    return STATUS.get(verdict, 1)


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def render(rows: list[dict], result: dict) -> str:
    lines = [r for r in rows if isinstance(r, dict) and "event_hash" in r]
    events = [r for r in lines if r.get("redacted") is not True]
    redacted = len(lines) - len(events)
    checkpoints = [r["checkpoint"] for r in rows if isinstance(r, dict) and isinstance(r.get("checkpoint"), dict)]
    trailer = next((r["trailer"] for r in rows if isinstance(r, dict) and isinstance(r.get("trailer"), dict)), {})
    errors = [r["error"] for r in rows if isinstance(r, dict) and set(r) == {"error"}]
    anchor = trailer.get("anchor") if isinstance(trailer.get("anchor"), dict) else None
    chain = result.get("chain", {})
    verdict = result.get("verdict", "fail")
    out = [HEAD]
    out.append(f'<h1>vitnum evidence report</h1><p class="verdict {esc(verdict)}">Verdict: {esc(verdict.upper())}</p>')
    seqs = [e.get("sequence_num") for e in lines if isinstance(e.get("sequence_num"), int)]
    times = sorted(e.get("occurred_at") for e in events if isinstance(e.get("occurred_at"), str))
    out.append("<h2>Summary</h2><table>")
    for label, value in [
        ("Tenant", chain.get("tenant_id") or trailer.get("tenant_id")),
        ("Events", len(events)),
        ("Chain range", f"{min(seqs)} to {max(seqs)}" if seqs else "none"),
        ("Head", chain.get("head")),
        ("First event", times[0] if times else None),
        ("Last event", times[-1] if times else None),
        ("Checkpoints", len(checkpoints)),
        ("Time stamps", sum(len(c.get("timestamps") or []) for c in checkpoints)),
        ("Chain check", f"{chain.get('status', 'fail').upper()} {chain.get('detail', '')}".strip()),
        *([("Redacted events", f"{redacted}, linked only: their AI system is outside the read key")]
          if redacted else []),
        *([("Anchor", f"{anchor.get('sequence_num')}:{anchor.get('event_hash')}")] if anchor else []),
        *([("Export error", ", ".join(map(str, errors)))] if errors else []),
    ]:
        out.append(f"<tr><th>{esc(label)}</th><td>{esc(value)}</td></tr>")
    out.append("</table>")
    out.append("<h2>Checks</h2><table><tr><th>Status</th><th>Checkpoint</th><th>Source</th><th>Check</th><th>Detail</th></tr>")
    for c in result.get("checks", []):
        out.append(
            f'<tr class="{esc(c.get("status"))}"><td>{esc(str(c.get("status")).upper())}</td>'
            f"<td>{esc(c.get('sequence_num'))}</td><td>{esc(c.get('source'))}</td>"
            f"<td>{esc(c.get('check'))} {esc(c.get('tsa_url', ''))}</td><td>{esc(c.get('detail'))}</td></tr>"
        )
    out.append("</table>")
    verified = {
        (c.get("sequence_num"), c.get("tsa_url")): c.get("gen_time")
        for c in result.get("checks", [])
        if c.get("check") == "timestamp" and c.get("source") == "export" and c.get("status") == "ok"
    }
    out.append(
        "<h2>Checkpoints and time stamps</h2><p>A time is shown only when the verifier checked the token.</p>"
        "<table><tr><th>Sequence</th><th>Event hash</th><th>Signed at</th><th>Key</th><th>Time stamps</th></tr>"
    )
    for cp in checkpoints:
        stamps = "<br>".join(
            f"{esc(verified.get((cp.get('sequence_num'), s.get('tsa_url')), 'not verified'))} {esc(s.get('tsa_url'))}"
            for s in cp.get("timestamps") or []
            if isinstance(s, dict)
        ) or "none"
        out.append(
            f"<tr><td>{esc(cp.get('sequence_num'))}</td><td class=\"hash\">{esc(cp.get('event_hash'))}</td>"
            f"<td>{esc(cp.get('signed_at'))}</td><td>{esc(cp.get('key_id'))}</td><td>{stamps}</td></tr>"
        )
    out.append("</table>")
    out.append(systems(events))
    out.append(runs(events))
    out.append("</body></html>\n")
    return "".join(out)


def systems(events: list[dict]) -> str:
    by: dict = {}
    for e in events:
        s = by.setdefault(e.get("ai_system_id"), {"count": 0, "kinds": {}, "modes": {}})
        s["count"] += 1
        s["kinds"][e.get("kind")] = s["kinds"].get(e.get("kind"), 0) + 1
        s["modes"][e.get("content_mode")] = s["modes"].get(e.get("content_mode"), 0) + 1
    out = [
        "<h2>Events per AI system</h2><table>"
        "<tr><th>AI system</th><th>Events</th><th>Kinds</th><th>Content modes</th></tr>"
    ]
    for system, s in sorted(by.items(), key=lambda kv: str(kv[0])):
        kinds = ", ".join(f"{esc(k)} {n}" for k, n in sorted(s["kinds"].items(), key=lambda kv: str(kv[0])))
        modes = ", ".join(f"{esc(k)} {n}" for k, n in sorted(s["modes"].items(), key=lambda kv: str(kv[0])))
        out.append(f"<tr><td>{esc(system)}</td><td>{s['count']}</td><td>{kinds}</td><td>{modes}</td></tr>")
    out.append("</table>")
    return "".join(out)


def runs(events: list[dict]) -> str:
    traces: dict = {}
    for e in events:
        if e.get("trace_id") is not None:
            traces.setdefault(e["trace_id"], []).append(e)
    out = [f"<h2>Runs by trace</h2><p>{len(traces)} traces. Each tree follows parent_event_id within its trace.</p>"]
    nodes = 0
    for n, (trace, members) in enumerate(sorted(traces.items(), key=lambda kv: str(kv[0]))):
        if n >= MAX_TRACES or nodes >= MAX_NODES:
            out.append(f"<p>{len(traces) - n} more traces not shown.</p>")
            break
        ids = {e.get("event_id") for e in members}
        children: dict = {}
        roots = []
        for e in sorted(members, key=lambda e: e.get("sequence_num") or 0):
            parent = e.get("parent_event_id")
            if parent is not None and parent in ids and parent != e.get("event_id"):
                children.setdefault(parent, []).append(e)
            else:
                roots.append(e)
        out.append(f'<section class="trace"><h3>Trace {esc(trace)}</h3><ul>')
        seen: set = set()
        for root in roots:
            out.append(tree(root, children, seen))
        out.append("</ul></section>")
        nodes += len(members)
    return "".join(out)


def tree(root: dict, children: dict, seen: set) -> str:
    """The trace below root as nested lists, walked with a stack: a trace may be any depth."""
    out: list[str] = []
    stack: list = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
            continue
        key = item.get("sequence_num")
        if key in seen:
            continue
        seen.add(key)
        label = (
            f"#{esc(item.get('sequence_num'))} {esc(item.get('kind'))} "
            f"<span class=\"id\">{esc(item.get('event_id'))}</span> {esc(item.get('occurred_at'))}"
        )
        kids = [c for c in children.get(item.get("event_id"), []) if c.get("sequence_num") not in seen]
        if kids:
            out.append(f"<li>{label}<ul>")
            stack.append("</ul></li>")
            stack.extend(reversed(kids))
        else:
            out.append(f"<li>{label}</li>")
    return "".join(out)


HEAD = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>vitnum evidence report</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;color:#111;margin:2em auto;max-width:60em;padding:0 1em}
h1{font-size:1.6em;margin-bottom:.2em}h2{font-size:1.2em;margin-top:1.6em;border-bottom:1px solid #999}
h3{font-size:1em;margin:.8em 0 .2em}
table{border-collapse:collapse;width:100%;margin:.4em 0}
th,td{border:1px solid #bbb;padding:.25em .5em;text-align:left;vertical-align:top}
th{background:#eee}.hash,.id{font-family:ui-monospace,monospace;font-size:.85em;word-break:break-all}
.verdict{font-size:1.3em;font-weight:bold;padding:.4em .6em;border:2px solid}
.verdict.ok{border-color:#1a7f37;color:#1a7f37}.verdict.fail{border-color:#b00020;color:#b00020}
.verdict.incomplete{border-color:#9a6700;color:#9a6700}
tr.fail td{background:#fde8ea}tr.skip td,tr.incomplete td{background:#fff6d6}
ul{margin:.2em 0;padding-left:1.4em}.trace{break-inside:avoid}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}
</style></head><body>
"""


class Parser(argparse.ArgumentParser):
    """Exits 1 on a bad invocation, so it is never read as a verdict (2 is INCOMPLETE)."""

    def error(self, message: str):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main() -> int:
    parser = Parser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="build a pack")
    b.add_argument("--export", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--checkpoints", action="append", default=[])
    b.add_argument("--pubkey", action="append", default=[])
    b.add_argument("--tsa-ca")
    b.add_argument("--tsa-untrusted")
    b.add_argument("--tenant")
    b.add_argument("--system", action="store_true",
                   help="passed to verify_chain.py: verify a system chain export")
    b.add_argument("--anchor", metavar="SEQ:HASH", help="passed to verify_chain.py, for a range export")
    b.add_argument("--full", action="store_true", help="passed to verify_chain.py: refuse redacted lines")
    b.add_argument("--allow-redacted", type=int, default=0, metavar="N", help="passed to verify_chain.py")
    b.add_argument("--openssl", metavar="PATH", help="passed to verify_chain.py")
    b.add_argument("--zip", action="store_true")
    c = sub.add_parser("check", help="check a pack against your own keys and TSA CA")
    c.add_argument("dir")
    c.add_argument("--pubkey", action="append", required=True, metavar="KEYS",
                   help="your pinned public keys, as verify_chain.py takes them; repeatable")
    c.add_argument("--tsa-ca", required=True, metavar="PEM", help="your TSA CA certificates")
    c.add_argument("--tsa-untrusted", metavar="PEM", help="intermediate TSA certificates")
    c.add_argument("--tenant", help="every event must belong to this tenant")
    c.add_argument("--system", action="store_true",
                   help="verify a system chain export, as verify_chain.py does")
    c.add_argument("--anchor", metavar="SEQ:HASH", help="your anchor for a range export, as verify_chain.py takes it")
    c.add_argument("--full", action="store_true", help="refuse redacted lines, as verify_chain.py does")
    c.add_argument("--allow-redacted", type=int, default=0, metavar="N",
                   help="accept up to N redacted lines, as verify_chain.py does")
    c.add_argument("--openssl", metavar="PATH", help="the openssl to run, as verify_chain.py takes it")
    args = parser.parse_args()
    if args.system and args.tenant is not None:
        parser.error("--system and --tenant cannot be combined")
    if os.name == "nt":
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    return build(args) if args.command == "build" else check(args)


if __name__ == "__main__":
    sys.exit(main())
