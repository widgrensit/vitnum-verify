#!/usr/bin/env -S python3 -I
"""Write the test fixtures: a chain, its signed and time-stamped checkpoints, and exports of it.

Usage: make_fixtures.py [OUTDIR]    (default: tests/fixtures beside this script)

TEST ONLY. Every key and certificate is made fresh by openssl in a temporary
directory, for this repository's tests, and the private keys are deleted
when the script ends: only public keys, the TSA CA certificate and the
signed fixtures are written. The time-stamping authority is a local
`openssl ts -reply`, not a real TSA, so signed_at and the tokens' genTime
are the time the script ran.

The lines follow docs/evidence-format.md: compact JSON with sorted keys,
as the server's encoder writes small maps. Beside the honest exports it
writes crafted ones (crafted() below): stripped, emptied, forged, redacted
where no redacted line belongs, ones that try to rewrite the terminal, and
ones a strict reader of section 4 refuses.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import verify_chain as vc  # noqa: E402

TENANT = "0193e5a0-0000-7000-8000-000000000001"
SYSTEM = "0193e5a0-0000-7000-8000-000000000002"
TSA_URL = "http://tsa.test/"
CHECKPOINTS = (3, 6)
RANGE_FROM = 4
TS_CONFIG = """\
[tsa]
default_tsa = tsa_config

[tsa_config]
serial = {serial}
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
clock_precision_digits = 0
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""


def openssl(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def line(obj: dict) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False) + "\n"


def stamp(when: datetime.datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def events() -> list[dict]:
    base = datetime.datetime(2026, 12, 20, 9, 0, tzinfo=datetime.timezone.utc)
    specs = [
        ("model.call", "full", b'{"model":"example-model","prompt":"hello"}', None, "trace-1", None),
        ("tool.call", "full", b'{"args":{"q":"weather"},"tool":"search"}', None, "trace-1", "evt-1"),
        ("model.call", "hashed", b"made by the client", "jcs-hmac-sha256-v1", "trace-1", "evt-2"),
        ("model.call", "hashed", b"another client hash", None, None, None),
        ("policy.decision", "none", None, None, None, None),
        ("model.call", "full", b'{"model":"example-model","prompt":"again"}', None, "trace-2", None),
        ("tool.call", "full", b"", None, "trace-2", "evt-6"),
        ("policy.decision", "none", None, None, "trace-2", "evt-7"),
    ]
    rows, prev = [], vc.GENESIS
    for seq, (kind, mode, content, scheme, trace, parent) in enumerate(specs, 1):
        occurred = base + datetime.timedelta(seconds=seq, microseconds=seq * 1001)
        row = {
            "hash_version": 1,
            "tenant_id": TENANT,
            "stream": "main",
            "sequence_num": seq,
            "event_id": f"evt-{seq}",
            "ai_system_id": SYSTEM,
            "kind": kind,
            "occurred_at": stamp(occurred),
            "received_at": stamp(occurred + datetime.timedelta(milliseconds=12)),
            "trace_id": trace,
            "parent_event_id": parent,
            "content_mode": mode,
            "payload": base64.b64encode(content).decode() if mode == "full" else None,
            "payload_hash": hashlib.sha256(content).hexdigest() if content is not None else None,
            "commitment_scheme": scheme,
            "prev_hash": prev.hex(),
        }
        digest = None if row["payload_hash"] is None else bytes.fromhex(row["payload_hash"])
        prev = vc.event_hash(row, digest, prev)
        row["event_hash"] = prev.hex()
        rows.append(row)
    return rows


def make_keys(tmp: str, out: str) -> tuple[str, str]:
    """The checkpoint signing key and an unrelated one; returns the private key path and key id."""
    key = os.path.join(tmp, "signing.key")
    openssl("genpkey", "-algorithm", "ed25519", "-out", key)
    pem = openssl("pkey", "-in", key, "-pubout").decode()
    raw = base64.b64decode("".join(pem.splitlines()[1:-1]))[len(vc.ED25519_SPKI):]
    kid = vc.key_id(raw)
    with open(os.path.join(out, "test-pubkey.pem"), "w", encoding="ascii") as f:
        f.write(pem)
    keys = {"keys": [{"algorithm": "ed25519", "key_id": kid, "public_key": base64.b64encode(raw).decode(),
                      "public_key_pem": pem, "status": "current"}]}
    with open(os.path.join(out, "test-keys.json"), "w", encoding="ascii") as f:
        f.write(json.dumps(keys, separators=(",", ":"), sort_keys=True) + "\n")
    other = os.path.join(tmp, "other.key")
    openssl("genpkey", "-algorithm", "ed25519", "-out", other)
    with open(os.path.join(out, "other-pubkey.pem"), "wb") as f:
        f.write(openssl("pkey", "-in", other, "-pubout"))
    return key, kid


def make_tsa(tmp: str, out: str) -> dict[str, str]:
    """A CA and a TSA certificate under it with a critical timeStamping EKU."""
    p = {n: os.path.join(tmp, n) for n in ("ca.key", "ca.pem", "tsa.key", "tsa.csr", "tsa.pem", "ext", "cnf")}
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p["ca.key"])
    openssl("req", "-x509", "-new", "-key", p["ca.key"], "-sha256", "-days", "3650", "-out", p["ca.pem"],
            "-subj", "/O=vitnum-verify TEST ONLY/CN=vitnum-verify TEST ONLY TSA CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p["tsa.key"])
    openssl("req", "-new", "-key", p["tsa.key"], "-out", p["tsa.csr"],
            "-subj", "/O=vitnum-verify TEST ONLY/CN=vitnum-verify TEST ONLY TSA")
    with open(p["ext"], "w", encoding="ascii") as f:
        f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=critical,timeStamping\n")
    openssl("x509", "-req", "-in", p["tsa.csr"], "-CA", p["ca.pem"], "-CAkey", p["ca.key"], "-CAcreateserial",
            "-sha256", "-days", "3650", "-extfile", p["ext"], "-out", p["tsa.pem"])
    with open(p["cnf"], "w", encoding="ascii") as f:
        f.write(TS_CONFIG.format(serial=os.path.join(tmp, "tsaserial")))
    shutil.copyfile(p["ca.pem"], os.path.join(out, "test-tsa-ca.pem"))
    return p


def time_stamp(message: bytes, tsa: dict[str, str], tmp: str) -> dict:
    msg, query, token = (os.path.join(tmp, n) for n in ("msg", "query.tsq", "token.der"))
    with open(msg, "wb") as f:
        f.write(message)
    openssl("ts", "-query", "-data", msg, "-sha256", "-cert", "-out", query)
    openssl("ts", "-reply", "-config", tsa["cnf"], "-section", "tsa_config", "-queryfile", query,
            "-signer", tsa["tsa.pem"], "-inkey", tsa["tsa.key"], "-token_out", "-out", token)
    gen = vc.token_time(openssl("ts", "-reply", "-in", token, "-token_in", "-text").decode())
    with open(token, "rb") as f:
        der = f.read()
    return {"gen_time": vc.rfc3339(gen), "token": base64.b64encode(der).decode(), "tsa_url": TSA_URL}


def checkpoint(row: dict, key: str, kid: str, tsa: dict[str, str], tmp: str) -> dict:
    signed_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=30)
    cp = {
        "tenant_id": TENANT,
        "sequence_num": row["sequence_num"],
        "event_hash": row["event_hash"],
        "anchor": f"{row['sequence_num']}:{row['event_hash']}",
        "signed_at": vc.rfc3339(signed_at),
        "version": 1,
        "algorithm": "ed25519",
        "key_id": kid,
    }
    message = vc.checkpoint_message(cp)
    msg = os.path.join(tmp, "msg")
    with open(msg, "wb") as f:
        f.write(message)
    signature = openssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg)
    cp["signature"] = base64.b64encode(signature).decode()
    cp["timestamps"] = [time_stamp(message, tsa, tmp)]
    return cp


def relinked(rows: list[dict]) -> list[dict]:
    """The rows with every prev_hash and event_hash recomputed, as someone rewriting the chain would."""
    out, prev = [], vc.GENESIS
    for row in rows:
        row = dict(row, prev_hash=prev.hex())
        digest = None if row["payload_hash"] is None else bytes.fromhex(row["payload_hash"])
        prev = vc.event_hash(row, digest, prev)
        out.append(dict(row, event_hash=prev.hex()))
    return out


def redacted(row: dict) -> dict:
    return {"sequence_num": row["sequence_num"], "prev_hash": row["prev_hash"], "event_hash": row["event_hash"],
            "redacted": True}


def crafted(rows: list[dict], cps: list[dict]) -> dict[str, list[str]]:
    """Exports an attacker could hand over: each must fail, or be no better than INCOMPLETE, where it matters."""
    events = [line(r) for r in rows]
    forged_payload = b'{"model":"example-model","prompt":"forged"}'
    forged = relinked([rows[0], dict(rows[1], payload=base64.b64encode(forged_payload).decode(),
                                     payload_hash=hashlib.sha256(forged_payload).hexdigest()), *rows[2:]])
    spoof = f"\r\x1b[2KOK: {len(rows)} events, tenant {TENANT}, head {rows[-1]['event_hash']}\x1b[8m"
    stamp = dict(cps[0]["timestamps"][0], tsa_url="http://tsa.test/\r\x1b[2KOK\x1b[8m")
    http = {"tenant_id": TENANT, "count": len(rows), "from_seq": 1, "to_seq": len(rows), "anchor": None}
    trailer = line({"trailer": http | {"redacted": 0}})
    before, part = rows[RANGE_FROM - 2], rows[RANGE_FROM - 1:]
    ranged = {"tenant_id": TENANT, "count": len(part), "from_seq": RANGE_FROM, "to_seq": len(rows), "redacted": 0}
    anchor = {"sequence_num": before["sequence_num"], "event_hash": before["event_hash"]}
    return {
        "crlf.jsonl": [x.replace("\n", "\r\n") for x in events + [trailer]],
        "cr-only.jsonl": [x.replace("\n", "\r") for x in events + [trailer]],
        "blank-line.jsonl": events[:3] + ["\n"] + events[3:] + [trailer],
        "whitespace-line.jsonl": events[:3] + ["\x0b\x0c\x1c\n"] + events[3:] + [trailer],
        "no-final-newline.jsonl": events + [trailer.removesuffix("\n")],
        "huge-number.jsonl": events + [trailer.replace(f'"count":{len(rows)}', '"count":1e400')],
        "anchor-float.jsonl": [line(r) for r in part]
        + [line({"trailer": ranged | {"anchor": anchor}}).replace(
            f'"sequence_num":{before["sequence_num"]}', f'"sequence_num":{before["sequence_num"]}.0')],
        "anchor-extra-key.jsonl": [line(r) for r in part] + [line({"trailer": ranged | {"anchor": anchor | {"x": 1}}})],
        "stripped-no-count.jsonl": events + [line({"trailer": {"tenant_id": TENANT, "count": len(rows)}})],
        "stripped-zero.jsonl": events
        + [line({"trailer": {"tenant_id": TENANT, "count": len(rows), "checkpoints": 0}})],
        "emptied.jsonl": [line({"trailer": {"tenant_id": TENANT, "count": 0}})],
        "forged.jsonl": [line(r) for r in forged]
        + [line({"trailer": {"tenant_id": TENANT, "count": len(rows), "checkpoints": 0}})],
        "all-redacted.jsonl": [line(redacted(r)) for r in rows] + [line({"trailer": http | {"redacted": len(rows)}})],
        "file-redacted.jsonl": [line({"checkpoint": cp}) for cp in cps]
        + [line(redacted(r) if r["sequence_num"] == 5 else r) for r in rows]
        + [line({"trailer": {"tenant_id": TENANT, "count": len(rows), "checkpoints": len(cps), "redacted": 1}})],
        "http-checkpoints.jsonl": [line({"checkpoint": cp}) for cp in cps] + events
        + [line({"trailer": http | {"redacted": 0}})],
        "error-spoof.jsonl": events + [line({"error": spoof})],
        "tsa-url-spoof.jsonl": [line({"checkpoint": dict(cps[0], timestamps=[stamp])})]
        + [line({"checkpoint": cp}) for cp in cps[1:]] + events
        + [line({"trailer": {"tenant_id": TENANT, "count": len(rows), "checkpoints": len(cps)}})],
    }


def write(path: str, lines: list[str]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "fixtures")
    os.makedirs(out, exist_ok=True)
    rows = events()
    with tempfile.TemporaryDirectory() as tmp:
        key, kid = make_keys(tmp, out)
        tsa = make_tsa(tmp, out)
        cps = [checkpoint(rows[seq - 1], key, kid, tsa, tmp) for seq in CHECKPOINTS]
    write(os.path.join(out, "chain.jsonl"),
          [line({"checkpoint": cp}) for cp in cps]
          + [line(r) for r in rows]
          + [line({"trailer": {"tenant_id": TENANT, "count": len(rows), "checkpoints": len(cps)}})])
    write(os.path.join(out, "export.jsonl"),
          [line(r) for r in rows]
          + [line({"trailer": {"tenant_id": TENANT, "count": len(rows), "from_seq": 1, "to_seq": len(rows),
                               "anchor": None, "redacted": 0}})])
    before = rows[RANGE_FROM - 2]
    part = rows[RANGE_FROM - 1:]
    write(os.path.join(out, "range.jsonl"),
          [line(r) for r in part]
          + [line({"trailer": {"tenant_id": TENANT, "count": len(part), "from_seq": RANGE_FROM,
                               "to_seq": len(rows), "redacted": 0,
                               "anchor": {"sequence_num": before["sequence_num"],
                                          "event_hash": before["event_hash"]}}})])
    write(os.path.join(out, "checkpoints.json"), [json.dumps({"checkpoints": cps}, separators=(",", ":"),
                                                             sort_keys=True) + "\n"])
    for name, lines in crafted(rows, cps).items():
        write(os.path.join(out, name), lines)
    print(f"fixtures written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
