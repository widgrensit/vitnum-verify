#!/usr/bin/env -S python3 -I
"""Verify a vitnum chain export (JSON lines) with no Erlang and no database.

Usage: verify_chain.py EXPORT.jsonl [--tenant UUID] [--receipt SEQ:HASH ...] [--head HEX]
                       [--anchor SEQ:HASH] [--full] [--allow-redacted N]
                       [--pubkey KEYS ...] [--checkpoints FILE ...]
                       [--tsa-ca PEM] [--tsa-untrusted PEM] [--max-stamp-delay SECONDS]
                       [--openssl PATH] [--json] [--system]

The export must be a regular file, each line ended by \\n alone, none
blank and none over 64 Mi characters. Recomputes every payload hash from
the exported bytes and every event hash from its envelope, and checks each
event links to the one before. The export ends with a trailer line in one
of two shapes: a file export's gives the tenant, the event count and the
number of checkpoint lines; that of
GET /v1/export gives the tenant, the event count, its range from_seq to
to_seq (1 to 0 for an empty chain), its anchor and the number of redacted
lines. Any other trailer fails, as does a file without one, or whose lines
do not match it. The trailer is not signed: it catches a file cut short by
accident, not one stripped on purpose, since whoever strips lines can
rewrite the trailer to match. Only a checkpoint or receipt you hold
yourself catches that. An export that ended with an {"error": ...} line
in place of a trailer fails. Events removed from the end before the
export show only against a receipt you kept: pass it with --receipt.

An export of a range that starts after sequence 1 needs --anchor SEQ:HASH,
the hash of the event before its first, taken from a checkpoint or receipt
you hold: the first event must be SEQ + 1 and link to HASH. Without it the
range is refused, since anything can be made to link to a hash it names
itself.

A redacted line (an event of an AI system the read key does not cover)
holds only its sequence number and hashes, and only an export of
GET /v1/export may hold one. Its hash cannot be recomputed, so it is
checked only to link to the event before it and to be the one the next
event links to; the count of such lines is reported. Nothing about what a
redacted line stands for is checked: not its content, not which AI system
it came from. A server could show an event of your own systems as
redacted, with its true hashes. So an export with redacted lines is at
best INCOMPLETE, unless you accept them with --allow-redacted N, N at
least their count. With a read key that covers every AI system pass
--full, which refuses any redacted line.

An event of envelope version 2 may name its source, one sending process,
and its number within it, source_seq. Each source must send for one AI
system and use each number once, or the export fails. A number missing
between 1 (in a range, the source's lowest number in it) and the source's
highest is a gap: an event the source sent that the chain does not hold.
It makes the verdict at best INCOMPLETE, and is reported with the source
and the numbers missing (in --json, the first 1000 gaps and gap_count). Every source is listed with its highest number,
when that event occurred and whether the source closed, so a loss after
the highest number can be judged against the AI system's heartbeat
interval.

Signed checkpoints, in the export or kept by you from GET /v1/checkpoints
(--checkpoints), are checked against the Ed25519 public keys you pinned
(--pubkey: PEM, or the JSON of /.well-known/vitnum-checkpoint-keys), and
against the chain: the event at each checkpoint's sequence number must
have its hash, so a rewritten or cut-off chain fails against a checkpoint
signed before. A checkpoint before a range's anchor cannot be checked
against it and is skipped. Signatures are checked with `openssl pkeyutl`,
and RFC 3161 time stamps against the TSA's CA (--tsa-ca) with `openssl ts
-verify` at the token's genTime. A time stamp must also agree with its
checkpoint: the token's genTime is the export's gen_time, no more than 5
minutes before signed_at and no more than --max-stamp-delay after it, so a
head signed with a backdated signed_at fails. With --tsa-ca, a checkpoint
without a time stamp fails.

With --pubkey, at least one checkpoint must be signed by one of those keys
and match the chain, or the verdict is FAIL: anyone can recompute a chain
and its trailer. The events after the newest such checkpoint are covered
by no signature; their number is reported.

openssl is looked up on PATH, never in the current directory or a
relative PATH entry; --openssl PATH names it. Each check prints a verdict,
then the whole; --json prints the same as JSON. Text taken from the export
is printed with its control characters escaped.
docs/evidence-format.md in the vitnum-verify repository describes every
format checked here.

Take this script from the vitnum-verify repository,
https://github.com/widgrensit/vitnum-verify; never run a copy that came
with the export it is meant to check.

Exit 0 when the chain holds and every check passed (VERDICT: OK); 1 when
any check failed (VERDICT: FAIL); 2 when none failed but some were skipped
for want of a key, a CA or openssl, redacted lines were not accepted, or a
source has a gap (VERDICT: INCOMPLETE), which is not a pass. Checkpoint
checks run whenever the export starts with a checkpoint or a checkpoint
option is given.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile

GENESIS = bytes(32)
TAG = b"vitnum-event"
SYSTEM_TAG = b"vitnum-system-event"
NIL_UUID = "00000000-0000-0000-0000-000000000000"
LATEST = 2
FIELDS = {
    "hash_version",
    "tenant_id",
    "stream",
    "sequence_num",
    "event_id",
    "ai_system_id",
    "kind",
    "occurred_at",
    "received_at",
    "trace_id",
    "parent_event_id",
    "content_mode",
    "payload",
    "payload_hash",
    "commitment_scheme",
    "prev_hash",
    "event_hash",
}
STRINGS = (
    "tenant_id",
    "stream",
    "event_id",
    "ai_system_id",
    "kind",
    "occurred_at",
    "received_at",
    "content_mode",
)
FIELDS_V2 = FIELDS | {"source", "source_seq"}
OPTIONAL = ("trace_id", "parent_event_id", "payload", "payload_hash", "commitment_scheme")
HEX = ("prev_hash", "event_hash")
MODES = ("full", "hashed", "none")
REDACTED = {"sequence_num", "prev_hash", "event_hash", "redacted"}
FILE_TRAILER = {"tenant_id", "count", "checkpoints"}
HTTP_TRAILER = {"tenant_id", "count", "from_seq", "to_seq", "anchor", "redacted"}
ANCHOR = {"sequence_num", "event_hash"}
MAX_LINE = 64 << 20
HEX64 = re.compile(r"[0-9a-f]{64}")
SOURCE = re.compile(r"[a-z2-7]{26}")
CLOSED = "vitnum.source_closed"
SHOWN_GAPS = 20
LISTED_GAPS = 1000
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


def shown(text) -> str:
    """Text from an export or pack as printed: every non-printable character escaped, as repr() does."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(text))


def field(value: bytes) -> bytes:
    return b"\x01" + struct.pack(">I", len(value)) + value


def optional(value: str | None) -> bytes:
    return b"\x00" if value is None else field(value.encode())


def event_hash(row: dict, payload_hash: bytes | None, prev_hash: bytes, tag: bytes = TAG) -> bytes:
    version = row["hash_version"]
    parts = [
        field(tag),
        bytes([version]),
        field(row["tenant_id"].encode()),
        field(row["stream"].encode()),
        field(str(row["sequence_num"]).encode()),
        field(row["event_id"].encode()),
        field(row["ai_system_id"].encode()),
        field(row["kind"].encode()),
        field(row["occurred_at"].encode()),
        field(row["received_at"].encode()),
        optional(row["trace_id"]),
        optional(row["parent_event_id"]),
        field(row["content_mode"].encode()),
        b"\x00" if payload_hash is None else field(payload_hash),
        optional(row["commitment_scheme"]),
    ]
    if version >= 2:
        seq = row["source_seq"]
        parts += [optional(row["source"]), optional(None if seq is None else str(seq))]
    parts.append(field(prev_hash))
    return hashlib.sha256(b"".join(parts)).digest()


def strict_object(pairs: list) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def reject_constant(name: str) -> None:
    raise ValueError(f"not JSON: {name}")


def finite(text: str) -> float:
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError(f"number out of range: {text[:40]}")
    return value


def parse(raw: str) -> dict:
    value = json.loads(raw, object_pairs_hook=strict_object, parse_constant=reject_constant, parse_float=finite)
    if not isinstance(value, dict):
        raise ValueError("line is not a JSON object")
    return value


def open_export(path: str):
    """The export, opened only if it is a regular file: a FIFO or a device could hang or never end."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError(f"{path}: not a regular file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path}: not a regular file")
        return os.fdopen(fd, encoding="utf-8", newline="")
    except BaseException:
        os.close(fd)
        raise


def export_lines(f):
    """Each line of an open export, as section 4 has them: ended by \\n, with no \\r, never blank."""
    n = 0
    while raw := f.readline(MAX_LINE + 1):
        n += 1
        if len(raw) > MAX_LINE:
            raise ValueError(f"line {n}: longer than {MAX_LINE} characters")
        if "\r" in raw:
            raise ValueError(f"line {n}: holds \\r; lines end with \\n alone")
        if not raw.endswith("\n"):
            raise ValueError(f"line {n}: not ended by \\n")
        if not raw.strip():
            raise ValueError(f"line {n}: blank")
        yield raw


def check_row(row: dict, where: str, system: bool = False) -> None:
    fields = FIELDS_V2 if type(row.get("hash_version")) is int and row["hash_version"] >= 2 else FIELDS
    if set(row) != fields:
        raise ValueError(f"{where}: unexpected fields {sorted(set(row) ^ fields)}")
    if type(row["sequence_num"]) is not int or type(row["hash_version"]) is not int:
        raise ValueError(f"{where}: sequence_num and hash_version must be integers")
    if fields is FIELDS_V2:
        check_source(row, where)
    for name in STRINGS + HEX:
        if type(row[name]) is not str:
            raise ValueError(f"{where}: {name} must be a string")
    for name in OPTIONAL:
        if row[name] is not None and type(row[name]) is not str:
            raise ValueError(f"{where}: {name} must be a string or null")
    for name in HEX + ("payload_hash",):
        value = row[name]
        if value is not None and not HEX64.fullmatch(value):
            raise ValueError(f"{where}: {name} must be 64 lowercase hex digits")
    for name in ("occurred_at", "received_at"):
        if not TIMESTAMP.fullmatch(row[name]):
            raise ValueError(f"{where}: {name} is not RFC 3339 UTC with six fraction digits")
    if system:
        if row["hash_version"] != 2:
            raise ValueError(f"{where}: a system chain event has hash_version 2")
        if row["tenant_id"] != NIL_UUID:
            raise ValueError(f"{where}: a system chain event tenant_id must be the nil UUID {NIL_UUID}")
        if row["ai_system_id"] != NIL_UUID:
            raise ValueError(f"{where}: a system chain event ai_system_id must be the nil UUID {NIL_UUID}")
        if row["stream"] != "system":
            raise ValueError(f"{where}: a system chain event stream must be system")
        if row.get("source") is not None or row.get("source_seq") is not None:
            raise ValueError(f"{where}: a system chain event has no source or source_seq")
    else:
        if row["tenant_id"] == NIL_UUID:
            raise ValueError(f"{where}: tenant {NIL_UUID} is reserved for the system chain")
        if row["stream"] == "system":
            raise ValueError(f"{where}: stream system is reserved for the system chain")


def check_source(row: dict, where: str) -> None:
    source, seq = row["source"], row["source_seq"]
    if source is None and seq is None:
        return
    if type(source) is not str or not SOURCE.fullmatch(source):
        raise ValueError(f"{where}: source must be 26 characters of lowercase base32, or null with source_seq")
    if type(seq) is not int or seq < 1:
        raise ValueError(f"{where}: source_seq must be an integer from 1, or null with source")


class Source:
    """The numbers one source's events hold: runs of those that arrive in order, the rest sorted in once, at the end."""

    def __init__(self, ai_system: str):
        self.ai_system = ai_system
        self.starts: list[int] = []
        self.ends: list[int] = []
        self.late: list[tuple[int, str]] = []
        self.last_at = ""
        self.closed = False

    def add(self, n: int, where: str) -> None:
        if self.ends and n <= self.ends[-1]:
            self.late.append((n, where))
        elif self.ends and n == self.ends[-1] + 1:
            self.ends[-1] = n
        else:
            self.starts.append(n)
            self.ends.append(n)

    def settle(self) -> None:
        # A late number is always later in the file than a run holding it, and sorts after it.
        items = sorted([*((a, -1, b, "") for a, b in zip(self.starts, self.ends, strict=True)),
                        *((n, i, n, where) for i, (n, where) in enumerate(self.late))])
        self.starts, self.ends, self.late = [], [], []
        for a, _, b, where in items:
            if self.ends and a <= self.ends[-1]:
                raise ValueError(f"{where}: source_seq {a} appears twice in its source")
            if self.ends and a == self.ends[-1] + 1:
                self.ends[-1] = b
            else:
                self.starts.append(a)
                self.ends.append(b)

    def summary(self, name: str, ranged: bool) -> dict:
        self.settle()
        low = self.starts[0] if ranged else 1
        gaps, expect, missing = [], low, 0
        for a, b in zip(self.starts, self.ends, strict=True):
            if a > expect:
                missing += a - expect
                gaps.append([expect, a - 1])
            expect = b + 1
        return {
            "source": name,
            "ai_system_id": self.ai_system,
            "from": low,
            "highest": self.ends[-1],
            "last_at": self.last_at,
            "closed": self.closed,
            "missing": missing,
            "gap_count": len(gaps),
            "gaps": gaps[:LISTED_GAPS],
        }


def take_source(sources: dict[str, Source], row: dict, where: str) -> None:
    name = row.get("source")
    if name is None:
        return
    src = sources.setdefault(name, Source(row["ai_system_id"]))
    if row["ai_system_id"] != src.ai_system:
        raise ValueError(f"{where}: source {name} sends for AI system {src.ai_system}, not {row['ai_system_id']}")
    src.add(row["source_seq"], where)
    if row["source_seq"] == src.ends[-1]:
        src.last_at = row["occurred_at"]
    if row["kind"] == CLOSED:
        src.closed = True


def gap_text(s: dict) -> str:
    shown = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in s["gaps"][:SHOWN_GAPS])
    more = "" if s["gap_count"] <= SHOWN_GAPS else f" and {s['gap_count'] - SHOWN_GAPS} more gaps"
    return f"source {s['source']} (AI system {s['ai_system_id']}) misses {s['missing']}: {shown}{more}"


def check_redacted(row: dict, where: str) -> None:
    if set(row) != REDACTED or row["redacted"] is not True:
        raise ValueError(f"{where}: unexpected fields {sorted(set(row) ^ REDACTED)}")
    if type(row["sequence_num"]) is not int:
        raise ValueError(f"{where}: sequence_num must be an integer")
    for name in HEX:
        if type(row[name]) is not str or not HEX64.fullmatch(row[name]):
            raise ValueError(f"{where}: {name} must be 64 lowercase hex digits")


def content(row: dict, where: str) -> bytes | None:
    mode, payload, digest = row["content_mode"], row["payload"], row["payload_hash"]
    if mode != "hashed" and row["commitment_scheme"] is not None:
        raise ValueError(f"{where}: commitment_scheme without a client hash")
    if mode == "full" and payload is not None and digest is not None:
        computed = hashlib.sha256(payload_bytes(payload, where)).digest()
        if computed.hex() != digest:
            raise ValueError(f"{where}: payload does not match its hash")
        return computed
    if mode == "full" and payload is None and digest is not None:
        return bytes.fromhex(digest)
    if mode == "hashed" and payload is None and digest is not None:
        return bytes.fromhex(digest)
    if mode == "none" and payload is None and digest is None:
        return None
    raise ValueError(f"{where}: content does not match content_mode {mode!r}")


def payload_bytes(encoded: str, where: str) -> bytes:
    raw = base64.b64decode(encoded, validate=True)
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise ValueError(f"{where}: payload is not canonical base64")
    return raw


def verify(
    lines,
    tenant: str | None,
    head: str | None,
    receipts: dict[int, str],
    checkpoints: list | None = None,
    marks: dict[int, bytes | None] | None = None,
    anchor: tuple[int, str] | None = None,
    full: bool = False,
    system: bool = False,
):
    prev = GENESIS if anchor is None else bytes.fromhex(anchor[1])
    seq = 0 if anchor is None else anchor[0]
    if marks is not None and anchor is not None and seq in marks:
        marks[seq] = prev
    first: int | None = None
    count = 0
    floor = 1
    redacted = 0
    seen_tenant = tenant
    trailer = None
    pending = dict(receipts)
    sources: dict[str, Source] = {}
    for raw in lines:
        if trailer is not None:
            raise ValueError("lines after the trailer")
        row = parse(raw)
        if set(row) == {"trailer"}:
            trailer = row["trailer"]
            continue
        if set(row) == {"checkpoint"} and checkpoints is not None:
            take_checkpoint(row["checkpoint"], count, checkpoints, marks)
            continue
        if set(row) == {"error"}:
            raise ValueError(f"the export ended with an error: {row['error']}")
        if first is None:
            found = row.get("sequence_num")
            if anchor is None and type(found) is int and found > 1:
                raise ValueError(
                    f"export starts at sequence {found}: pass --anchor {found - 1}:HASH "
                    "from a checkpoint or receipt you hold"
                )
            first = seq + 1
        seq += 1
        count += 1
        where = f"sequence {seq}"
        if "redacted" in row:
            if system:
                raise ValueError(f"{where}: redacted lines in a system chain export")
            if full:
                raise ValueError(f"{where}: redacted, and --full allows none")
            check_redacted(row, where)
        else:
            check_row(row, where, system)
        if row["sequence_num"] != seq:
            raise ValueError(f"{where}: sequence gap, found {row['sequence_num']}")
        if bytes.fromhex(row["prev_hash"]) != prev:
            raise ValueError(f"{where}: does not link to the event before it")
        if "redacted" in row:
            redacted += 1
            computed = bytes.fromhex(row["event_hash"])
        else:
            if seen_tenant is None:
                seen_tenant = row["tenant_id"]
            elif row["tenant_id"] != seen_tenant:
                raise ValueError(f"{where}: tenant {row['tenant_id']} is not {seen_tenant}")
            if row["hash_version"] > LATEST:
                raise ValueError(f"{where}: unknown hash version {row['hash_version']}")
            if row["hash_version"] < floor:
                raise ValueError(f"{where}: hash version went down to {row['hash_version']}")
            floor = row["hash_version"]
            if not system:
                take_source(sources, row, where)
            payload_hash = content(row, where)
            computed = event_hash(row, payload_hash, prev, SYSTEM_TAG if system else TAG)
            if computed.hex() != row["event_hash"]:
                raise ValueError(f"{where}: event hash does not match its fields")
        prev = computed
        if marks is not None and seq in marks:
            marks[seq] = computed
        wanted = pending.pop(seq, None)
        if wanted is not None and computed.hex() != wanted:
            raise ValueError(f"{where}: event hash is not the receipt {wanted}")
    if trailer is None:
        raise ValueError("no trailer line: the export is incomplete")
    shape = trailer_shape(trailer)
    read = 0 if checkpoints is None else len(checkpoints)
    if shape == "http" and read:
        raise ValueError("checkpoint lines in an HTTP export")
    if shape == "file" and redacted:
        raise ValueError("redacted lines in a file export")
    check_trailer(trailer, count, first, seq, redacted, anchor)
    if shape == "file" and (type(trailer["checkpoints"]) is not int or trailer["checkpoints"] != read):
        raise ValueError(f"trailer does not match the {read} checkpoints read")
    if seen_tenant is None:
        seen_tenant = trailer.get("tenant_id")
    if type(seen_tenant) is not str or trailer.get("tenant_id") != seen_tenant:
        raise ValueError(f"trailer tenant is not {seen_tenant}")
    if not system and seen_tenant == NIL_UUID:
        raise ValueError(f"tenant {NIL_UUID} is reserved for the system chain")
    if pending:
        raise ValueError(f"receipts for missing events: {sorted(pending)}")
    if head is not None and prev.hex() != head.lower():
        raise ValueError(f"head {prev.hex()} is not the receipt head {head}")
    summaries = [src.summary(name, anchor is not None) for name, src in sorted(sources.items())]
    span = {"first": first, "last": seq, "redacted": redacted, "lists_checkpoints": shape == "file",
            "sources": summaries}
    return seen_tenant, count, prev, span


def trailer_shape(trailer: object) -> str:
    if isinstance(trailer, dict) and set(trailer) == FILE_TRAILER:
        return "file"
    if isinstance(trailer, dict) and set(trailer) == HTTP_TRAILER:
        return "http"
    raise ValueError("trailer is neither a file export's nor an HTTP export's")


def check_trailer(
    trailer: object,
    count: int,
    first: int | None,
    last: int,
    redacted: int,
    anchor: tuple[int, str] | None,
) -> None:
    if not isinstance(trailer, dict) or type(trailer.get("count")) is not int:
        raise ValueError("trailer has no count")
    if trailer["count"] != count:
        raise ValueError(f"trailer does not match the {count} events read")
    for name in ("from_seq", "to_seq", "redacted"):
        if name in trailer and type(trailer[name]) is not int:
            raise ValueError(f"trailer {name} must be an integer")
    if count > 0 and "from_seq" in trailer and trailer["from_seq"] != first:
        raise ValueError(f"trailer range starts at {trailer['from_seq']}, the events at {first}")
    if count > 0 and "to_seq" in trailer and trailer["to_seq"] != last:
        raise ValueError(f"trailer range ends at {trailer['to_seq']}, the events at {last}")
    if "from_seq" in trailer:
        low, high = trailer["from_seq"], trailer["to_seq"]
        if (low, high) == (1, 0):
            size = 0
        elif low < 1 or high < low:
            raise ValueError(f"trailer range {low} to {high} is not a range")
        else:
            size = high - low + 1
        if count != size:
            raise ValueError(f"trailer range {low} to {high} holds {size} events, not the {count} read")
    if trailer.get("redacted", 0) != redacted:
        raise ValueError(f"trailer does not match the {redacted} redacted events read")
    stated = trailer.get("anchor")
    if stated is not None:
        if anchor is None:
            raise ValueError("trailer states an anchor: pass --anchor")
        if (
            not isinstance(stated, dict)
            or set(stated) != ANCHOR
            or type(stated["sequence_num"]) is not int
            or type(stated["event_hash"]) is not str
            or (stated["sequence_num"], stated["event_hash"]) != anchor
        ):
            raise ValueError(f"trailer anchor {stated} is not the anchor given")


def anchor_from(arg: str | None) -> tuple[int, str] | None:
    if arg is None:
        return None
    seq, _, digest = arg.partition(":")
    digest = digest.lower()
    if not HEX64.fullmatch(digest):
        raise ValueError("--anchor hash must be 64 hex digits")
    if not digits(seq):
        raise ValueError("--anchor sequence must be digits")
    if int(seq) == 0 and digest != GENESIS.hex():
        raise ValueError("--anchor 0 is the genesis: its hash is 64 zeros")
    return int(seq), digest


def digits(text: str) -> bool:
    return text.isascii() and text.isdigit()


WHOLE = ("redacted", "sources", "coverage")
CHECKPOINT_TAG = b"vitnum-checkpoint"
CHECKPOINT_FIELDS = {
    "tenant_id",
    "sequence_num",
    "event_hash",
    "anchor",
    "signed_at",
    "version",
    "algorithm",
    "key_id",
    "signature",
    "timestamps",
}
STAMP_FIELDS = {"tsa_url", "gen_time", "token"}
STAMP_TIME = re.compile(
    r"^Time stamp: ([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))? ([0-9]{4}) GMT$", re.M
)
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
SKEW = datetime.timedelta(minutes=5)
MAX_STAMP_DELAY = 2 * 86400
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
KEY_ID = re.compile(r"[0-9a-f]{16}")


def take_checkpoint(cp, seq: int, checkpoints: list, marks: dict | None) -> None:
    if seq:
        raise ValueError("checkpoint line after the events")
    checkpoints.append(cp)
    if marks is not None and isinstance(cp, dict) and type(cp.get("sequence_num")) is int:
        marks.setdefault(cp["sequence_num"], None)


def check_checkpoint_shape(cp) -> None:
    if not isinstance(cp, dict) or set(cp) != CHECKPOINT_FIELDS:
        raise ValueError("not a checkpoint object")
    if type(cp["sequence_num"]) is not int or cp["sequence_num"] < 1:
        raise ValueError("sequence_num must be a positive integer")
    if type(cp["version"]) is not int or cp["version"] != 1 or cp["algorithm"] != "ed25519":
        raise ValueError(f"unknown version {cp['version']!r} or algorithm {cp['algorithm']!r}")
    for name in ("tenant_id", "event_hash", "signed_at", "key_id", "signature"):
        if type(cp[name]) is not str:
            raise ValueError(f"{name} must be a string")
    if not HEX64.fullmatch(cp["event_hash"]):
        raise ValueError("event_hash must be 64 lowercase hex digits")
    if cp["anchor"] != anchor_of(cp):
        raise ValueError("anchor is not sequence_num:event_hash")
    if not TIMESTAMP.fullmatch(cp["signed_at"]):
        raise ValueError("signed_at is not RFC 3339 UTC with six fraction digits")
    if not KEY_ID.fullmatch(cp["key_id"]):
        raise ValueError("key_id must be 16 lowercase hex digits")
    if not isinstance(cp["timestamps"], list):
        raise ValueError("timestamps must be a list")
    for stamp in cp["timestamps"]:
        if not isinstance(stamp, dict) or set(stamp) != STAMP_FIELDS:
            raise ValueError("a timestamp must hold tsa_url, gen_time and token")
        if not all(type(stamp[k]) is str for k in STAMP_FIELDS):
            raise ValueError("timestamp fields must be strings")
        if not (stamp["tsa_url"].isascii() and stamp["tsa_url"].isprintable()):
            raise ValueError("tsa_url must be printable ASCII")


def anchor_of(cp: dict) -> str:
    return f"{cp['sequence_num']}:{cp['event_hash']}"


def anchors(checks: list[dict]) -> list[str]:
    signed = {c["anchor"] for c in checks if c["check"] == "signature" and c["status"] == "ok" and "anchor" in c}
    return sorted(signed, key=lambda a: int(a.partition(":")[0]))


def checkpoint_message(cp: dict) -> bytes:
    return b"".join(
        [
            field(CHECKPOINT_TAG),
            bytes([1]),
            field(cp["tenant_id"].encode()),
            field(str(cp["sequence_num"]).encode()),
            field(bytes.fromhex(cp["event_hash"])),
            field(cp["signed_at"].encode()),
            field(cp["key_id"].encode()),
        ]
    )


def key_id(raw: bytes) -> str:
    return hashlib.sha256(raw).digest()[:8].hex()


def load_pubkeys(paths: list[str]) -> dict[str, tuple[bytes, datetime.datetime | None]]:
    """Key id to (raw public key, retired_at or None)."""
    keys: dict[str, tuple[bytes, datetime.datetime | None]] = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        retired: dict[bytes, datetime.datetime] = {}
        if text.lstrip().startswith("{"):
            entries = parse(text).get("keys")
            if not isinstance(entries, list) or not all(isinstance(k, dict) for k in entries):
                raise ValueError(f"{path}: no key list")
            raws = []
            for k in entries:
                if type(k.get("public_key")) is not str:
                    raise ValueError(f"{path}: public_key must be a string")
                raw = base64.b64decode(k["public_key"], validate=True)
                if k.get("retired_at") is not None:
                    if type(k["retired_at"]) is not str or not TIMESTAMP.fullmatch(k["retired_at"]):
                        raise ValueError(f"{path}: retired_at is not RFC 3339 UTC with six fraction digits")
                    retired[raw] = utc(k["retired_at"])
                if "key_id" in k and k["key_id"] != key_id(raw):
                    raise ValueError(f"{path}: key_id {k['key_id']!r} is not the key's")
                raws.append(raw)
        else:
            blocks = re.findall(
                r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", text, re.S
            )
            raws = []
            for block in blocks:
                der = base64.b64decode("".join(block.split()), validate=True)
                if len(der) != 44 or not der.startswith(ED25519_SPKI):
                    raise ValueError(f"{path}: not an Ed25519 public key")
                raws.append(der[len(ED25519_SPKI) :])
        if not raws:
            raise ValueError(f"{path}: no public key")
        for raw in raws:
            if len(raw) != 32:
                raise ValueError(f"{path}: not an Ed25519 public key")
            keys[key_id(raw)] = (raw, retired.get(raw))
    return keys


def load_kept(paths: list[str]) -> list[tuple[str, object]]:
    kept = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        try:
            doc = parse(text)
            items = doc["checkpoints"] if set(doc) == {"checkpoints"} else None
        except ValueError:
            items = None
        if items is None:
            items = []
            for raw in text.splitlines():
                if raw.strip():
                    row = parse(raw)
                    if set(row) != {"checkpoint"}:
                        continue
                    items.append(row["checkpoint"])
        if not isinstance(items, list):
            raise ValueError(f"{path}: no checkpoints")
        kept.extend((os.path.basename(path), cp) for cp in items)
    return kept


def find_openssl(given: str | None) -> str | None:
    """An absolute path to openssl: the one given, or the first on PATH outside the current directory."""
    if given is not None:
        path = os.path.abspath(given)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            raise ValueError(f"--openssl {given}: not an executable file")
        return path
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        cwd = None
    names = ["openssl"]
    if os.name == "nt":
        names = ["openssl" + ext.lower() for ext in os.environ.get("PATHEXT", ".EXE").split(os.pathsep) if ext]
    for entry in os.environ.get("PATH", os.defpath).split(os.pathsep):
        if not entry or not os.path.isabs(entry) or os.path.realpath(entry) == cwd:
            continue
        for name in names:
            path = os.path.join(entry, name)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


def openssl(exe: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([exe, *args], capture_output=True, text=True, check=False)


def verify_signature(cp: dict, raw: bytes, tmp: str, exe: str) -> bool:
    der = ED25519_SPKI + raw
    pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n"
    paths = {name: os.path.join(tmp, name) for name in ("key.pem", "msg", "sig")}
    with open(paths["key.pem"], "w", encoding="ascii") as f:
        f.write(pem)
    with open(paths["msg"], "wb") as f:
        f.write(checkpoint_message(cp))
    with open(paths["sig"], "wb") as f:
        f.write(base64.b64decode(cp["signature"], validate=True))
    result = openssl(
        exe,
        ["pkeyutl", "-verify", "-pubin", "-inkey", paths["key.pem"], "-rawin",
         "-in", paths["msg"], "-sigfile", paths["sig"]]
    )
    return result.returncode == 0


def utc(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc)


def rfc3339(when: datetime.datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def token_time(text: str) -> datetime.datetime | None:
    found = STAMP_TIME.search(text)
    if not found or found.group(1) not in MONTHS:
        return None
    month, day, hour, minute, second, fraction, year = found.groups()
    micro = int((fraction or "").ljust(6, "0")[:6])
    return datetime.datetime(int(year), MONTHS[month], int(day), int(hour), int(minute), int(second), micro,
                             tzinfo=datetime.timezone.utc)


def verify_stamp(cp: dict, stamp: dict, ca: str, untrusted: str | None, max_delay: int, tmp: str, exe: str):
    """Returns (ok, detail, genTime): genTime only when the token verifies."""
    msg, token = os.path.join(tmp, "msg"), os.path.join(tmp, "token.der")
    with open(msg, "wb") as f:
        f.write(checkpoint_message(cp))
    with open(token, "wb") as f:
        f.write(base64.b64decode(stamp["token"], validate=True))
    gen = token_time(openssl(exe, ["ts", "-reply", "-in", token, "-token_in", "-text"]).stdout)
    if gen is None:
        return False, "token has no readable genTime", None
    args = ["ts", "-verify", "-data", msg, "-in", token, "-token_in", "-CAfile", ca,
            "-attime", str(int(gen.timestamp()))]
    if untrusted:
        args += ["-untrusted", untrusted]
    result = openssl(exe, args)
    if result.returncode != 0 or "Verification: OK" not in result.stdout:
        return False, "token does not verify against the TSA CA", None
    if stamp["gen_time"] != rfc3339(gen):
        return False, f"gen_time {stamp['gen_time']} is not the token's {rfc3339(gen)}", None
    signed = utc(cp["signed_at"])
    if gen < signed - SKEW:
        return False, f"time-stamped {rfc3339(gen)}, before signed_at", None
    if gen > signed + datetime.timedelta(seconds=max_delay):
        return False, f"time-stamped {rfc3339(gen)}, {gen - signed} after signed_at: more than --max-stamp-delay", None
    return True, f"time-stamped {rfc3339(gen)}", gen


def check_checkpoints(found: list[tuple[str, object]], tenant: str | None, span: dict,
                      marks: dict[int, bytes | None], keys: dict[str, bytes] | None, args,
                      exported: set | None, exe: str | None) -> tuple[list[dict], int | None]:
    """The checks, and the newest checkpoint signed by a pinned key that matches the chain."""
    checks: list[dict] = []
    covered: list[int] = []
    with tempfile.TemporaryDirectory() as tmp:
        for source, cp in found:
            try:
                checks.extend(check_one(source, cp, tenant, span, marks, keys, args, exported, exe, tmp, covered))
            except Exception as err:  # noqa: BLE001 - an unreadable checkpoint is a FAIL
                seq = cp.get("sequence_num") if isinstance(cp, dict) else None
                checks.append({"check": "checkpoint", "source": source, "sequence_num": seq, "status": "fail",
                               "detail": str(err)})
    return checks, max(covered, default=None)


def check_one(source, cp, tenant, span, marks, keys, args, exported, exe, tmp, covered):
    seq = cp.get("sequence_num") if isinstance(cp, dict) else None
    base = {"check": "checkpoint", "source": source, "sequence_num": seq}
    try:
        check_checkpoint_shape(cp)
    except ValueError as err:
        return [{**base, "status": "fail", "detail": str(err)}]
    out = []
    if source != "export" and exported is not None and (cp["sequence_num"], cp["signature"]) not in exported:
        out.append({**base, "check": "kept", "status": "fail", "detail": "not among the export's checkpoints"})
    if tenant is not None and cp["tenant_id"] != tenant:
        return out + [{**base, "status": "fail", "detail": f"tenant {cp['tenant_id']} is not {tenant}"}]
    if keys is None:
        sig = ("skip", "no --pubkey given")
    elif cp["key_id"] not in keys:
        sig = ("fail", f"key {cp['key_id']} is not among the --pubkey keys")
    elif exe is None:
        sig = ("skip", "openssl not found")
    elif verify_signature(cp, keys[cp["key_id"]][0], tmp, exe):
        sig = ("ok", f"signed by key {cp['key_id']} at {cp['signed_at']}")
    else:
        sig = ("fail", f"signature does not verify with key {cp['key_id']}")
    signature = {**base, "check": "signature", "status": sig[0], "detail": sig[1], "anchor": anchor_of(cp)}
    out.append(signature)
    floor = args.anchor_seq
    if cp["sequence_num"] > span["last"]:
        match = ("fail", f"the chain ends at {span['last']}: events after it were removed")
    elif cp["sequence_num"] < floor:
        match = ("skip", f"before the exported range, which starts after {floor}")
    elif marks.get(cp["sequence_num"]) is None:
        match = ("fail", "the chain breaks before this checkpoint")
    elif marks[cp["sequence_num"]].hex() != cp["event_hash"]:
        match = ("fail", f"the chain has {marks[cp['sequence_num']].hex()} here, not {cp['event_hash']}")
    else:
        match = ("ok", "matches the chain")
    out.append({**base, "check": "chain_match", "status": match[0], "detail": match[1]})
    stamps = check_stamps(base, cp, args, exe, tmp)
    out.extend(stamps)
    retired = keys[cp["key_id"]][1] if sig[0] == "ok" else None
    if retired is not None:
        out.append(check_retired(base, cp, retired, stamps, args))
        if out[-1]["status"] != "ok":
            signature.pop("anchor")
    if "anchor" in signature and sig[0] == "ok" and match[0] == "ok":
        covered.append(cp["sequence_num"])
    return out


def check_retired(base: dict, cp: dict, retired: datetime.datetime, stamps: list[dict], args) -> dict:
    """A retired key may have been stolen: only a time stamp from before it was retired dates the checkpoint."""
    check = {**base, "check": "retired_key"}
    when = f"key {cp['key_id']} was retired at {rfc3339(retired)}"
    gens = sorted(utc(s["gen_time"]) for s in stamps if s["status"] == "ok" and s.get("gen_time"))
    if utc(cp["signed_at"]) >= retired:
        return {**check, "status": "fail", "detail": f"signed at {cp['signed_at']}, after {when}"}
    if not gens:
        status = "skip" if args.tsa_ca is None else "fail"
        return {**check, "status": status, "detail": f"{when}, and no checked time stamp shows it signed before"}
    if gens[0] >= retired:
        return {**check, "status": "fail", "detail": f"{when}, and its first time stamp is {rfc3339(gens[0])}"}
    return {**check, "status": "ok", "detail": f"time-stamped {rfc3339(gens[0])}, before {when}"}


def check_stamps(base: dict, cp: dict, args, exe: str | None, tmp: str) -> list[dict]:
    out = []
    for stamp in cp["timestamps"]:
        st = {**base, "check": "timestamp", "tsa_url": stamp["tsa_url"]}
        if args.tsa_ca is None:
            out.append({**st, "status": "skip", "detail": "no --tsa-ca given"})
        elif exe is None:
            out.append({**st, "status": "skip", "detail": "openssl not found"})
        else:
            good, detail, gen = verify_stamp(cp, stamp, args.tsa_ca, args.tsa_untrusted, args.max_stamp_delay, tmp,
                                             exe)
            out.append({**st, "status": "ok" if good else "fail", "detail": detail,
                        "gen_time": rfc3339(gen) if gen else None})
    if args.tsa_ca is not None and not cp["timestamps"]:
        out.append({**base, "check": "timestamp", "status": "fail",
                    "detail": "no time stamp, and --tsa-ca asks for one"})
    return out


def report(chain: dict, checks: list[dict], as_json: bool) -> int:
    failed = [c for c in checks + [chain] if c["status"] == "fail"]
    skipped = [c for c in checks if c["status"] in ("skip", "incomplete")]
    verdict = "fail" if failed else "incomplete" if skipped else "ok"
    status = {"ok": 0, "fail": 1, "incomplete": 2}[verdict]
    if as_json:
        result = {"verdict": verdict, "chain": chain, "checks": checks, "anchors": anchors(checks)}
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    print(shown(chain["line"]))
    for c in checks:
        if c["check"] in WHOLE:
            print(shown(f"{c['status'].upper()}: {c['check']}: {c['detail']}"))
            continue
        where = f"checkpoint {c['sequence_num']} ({c['source']})"
        what = c["check"] + (f" {c['tsa_url']}" if "tsa_url" in c else "")
        print(shown(f"{c['status'].upper()}: {where} {what}: {c['detail']}"))
    for a in anchors(checks):
        print(shown(f"ANCHOR: {a}"))
    total = len(checks) + 1
    if failed:
        print(f"VERDICT: FAIL, {len(failed)} of {total} checks failed")
    elif skipped:
        how = "incomplete or skipped" if any(c["status"] == "incomplete" for c in skipped) else "skipped"
        print(f"VERDICT: INCOMPLETE, {len(skipped)} of {total} checks {how}")
    else:
        print(f"VERDICT: OK, {total} checks passed")
    return status


def whole_checks(args, keys: dict | None, span: dict, covered: int | None, checks: list[dict]) -> list[dict]:
    """What the export as a whole lacks: content behind redacted lines, and a signature over the chain."""
    out = []
    n = span["redacted"]
    if n:
        accepted = n <= args.allow_redacted
        detail = f"{n} redacted events: content and AI system not checked"
        if accepted:
            detail += f", accepted by --allow-redacted {args.allow_redacted}"
        else:
            detail += f"; --allow-redacted {n} accepts them"
        out.append({"check": "redacted", "source": "export", "sequence_num": None, "redacted": n,
                    "status": "ok" if accepted else "skip", "detail": detail})
    if span["sources"]:
        out.append(sources_check(span["sources"]))
    if keys is None and args.tsa_ca is None:
        return out
    base = {"check": "coverage", "source": "export", "sequence_num": covered}
    if covered is not None:
        later = span["last"] - covered
        out.append({**base, "status": "ok", "uncovered": later,
                    "detail": f"checkpoint {covered} is signed by a --pubkey key and matches the chain; "
                    f"{later} events after it are covered by no signature"})
    elif keys is None or any(c["check"] in ("signature", "retired_key") and c["status"] == "skip" for c in checks):
        out.append({**base, "status": "skip", "uncovered": None,
                    "detail": "no checkpoint signature could be fully checked, so none covers the chain"})
    else:
        out.append({**base, "status": "fail", "uncovered": None,
                    "detail": "no checkpoint signed by a --pubkey key matches the chain"})
    return out


def sources_check(summaries: list[dict]) -> dict:
    """Rule 8 of section 3.1: a gap is not a failure, but nothing proves the missing events were never sent."""
    gapped = [s for s in summaries if s["missing"]]
    detail = f"{len(summaries)} sources, " + ("; ".join(map(gap_text, gapped)) if gapped else "no gaps")
    return {"check": "sources", "source": "export", "sequence_num": None, "sources": summaries,
            "status": "incomplete" if gapped else "ok", "detail": detail}


def checkpoint_main(args) -> int:
    found: list = []
    marks: dict[int, bytes | None] = {}
    chain = {"check": "chain"}
    span = {"last": sys.maxsize, "lists_checkpoints": True, "redacted": 0, "sources": []}
    tenant = NIL_UUID if args.system else args.tenant
    args.anchor_seq = 0
    try:
        anchor = anchor_from(args.anchor)
        args.anchor_seq = anchor[0] if anchor else 0
        kept = load_kept(args.checkpoints)
        keys = load_pubkeys(args.pubkey) if args.pubkey else None
        exe = find_openssl(args.openssl)
        for _, cp in kept:
            if isinstance(cp, dict) and type(cp.get("sequence_num")) is int:
                marks.setdefault(cp["sequence_num"], None)
    except Exception as err:  # noqa: BLE001 - a bad input is a FAIL verdict
        chain.update(status="fail", detail=str(err), line=f"FAIL: {err}")
        return report(chain, [], args.json)
    try:
        receipts = receipts_from(args.receipt)
        with open_export(args.export) as f:
            tenant, count, head, span = verify(export_lines(f), tenant, args.head, receipts, found, marks,
                                              anchor=anchor, full=args.full, system=args.system)
        chain.update(status="ok", tenant_id=tenant, count=count, head=head.hex(), redacted=span["redacted"],
                     line=f"OK: {count} events, tenant {tenant}, head {head.hex()}{notes(anchor, count, span)}")
    except Exception as err:  # noqa: BLE001 - every failure is a FAIL verdict
        chain.update(status="fail", detail=str(err), line=f"FAIL: {err}")
        # The trailer that tells the shape was never reached: only checkpoint lines show a file export.
        span["lists_checkpoints"] = bool(found)
    exported = None
    if span["lists_checkpoints"]:
        exported = {(cp.get("sequence_num"), cp.get("signature")) for cp in found if isinstance(cp, dict)}
    sources = [("export", cp) for cp in found] + kept
    checks, covered = check_checkpoints(sources, tenant, span, marks, keys, args, exported, exe)
    if tenant is None:
        for c in checks:
            c.pop("anchor", None)
    if chain["status"] == "ok":
        checks += whole_checks(args, keys, span, covered, checks)
    return report(chain, checks, args.json)


def receipts_from(args: list[str]) -> dict[int, str]:
    out: dict[int, str] = {}
    for r in args:
        seq, _, digest = r.partition(":")
        digest = digest.lower()
        if not digits(seq):
            raise ValueError(f"--receipt sequence must be digits: {r}")
        n = int(seq)
        if out.get(n, digest) != digest:
            raise ValueError(f"two different receipts for sequence {n}")
        out[n] = digest
    return out


def add_checkpoint_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--pubkey",
        action="append",
        default=[],
        metavar="KEYS",
        help="Ed25519 public keys to check checkpoint signatures with: PEM, or the JSON "
        "of /.well-known/vitnum-checkpoint-keys; repeat for several files. At least one checkpoint must "
        "then be signed by one of them and match the chain",
    )
    parser.add_argument(
        "--checkpoints",
        action="append",
        default=[],
        metavar="FILE",
        help="checkpoints you kept, as GET /v1/checkpoints returned them; repeatable",
    )
    parser.add_argument("--tsa-ca", metavar="PEM", help="CA certificates RFC 3161 tokens must chain to")
    parser.add_argument("--tsa-untrusted", metavar="PEM", help="intermediate TSA certificates")
    parser.add_argument(
        "--max-stamp-delay",
        type=int,
        default=MAX_STAMP_DELAY,
        metavar="SECONDS",
        help="a time stamp's genTime may be at most this long after the checkpoint's signed_at "
        f"(default {MAX_STAMP_DELAY}, two days)",
    )
    parser.add_argument("--openssl", metavar="PATH", help="the openssl to run; by default the first on PATH, "
                        "never one in the current directory")
    parser.add_argument("--json", action="store_true", help="print the verdict and every check as JSON")


def has_checkpoints(path: str) -> bool:
    try:
        with open_export(path) as f:
            first = f.readline(len('{"checkpoint":'))
        return first == '{"checkpoint":'
    except (OSError, ValueError):
        return False


class Parser(argparse.ArgumentParser):
    """Exits 1 on a bad invocation, so it is never read as a verdict (2 is INCOMPLETE)."""

    def error(self, message: str):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main() -> int:
    parser = Parser(description=__doc__.splitlines()[0])
    parser.add_argument("export")
    parser.add_argument("--tenant", help="every event must belong to this tenant")
    parser.add_argument(
        "--system",
        action="store_true",
        help="verify a system chain export (installation-wide operator events): the nil tenant and AI "
        f"system ({NIL_UUID}), stream system, no source, hash version 2 and the vitnum-system-event tag",
    )
    parser.add_argument("--head", help="the chain must end at this event hash")
    parser.add_argument(
        "--receipt",
        action="append",
        default=[],
        metavar="SEQ:HASH",
        help="the event at SEQ must have this hash; repeat for several receipts",
    )
    parser.add_argument(
        "--anchor",
        metavar="SEQ:HASH",
        help="the export must start at SEQ + 1 and link to HASH, the hash of event SEQ",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="refuse redacted lines: every event must be recomputed",
    )
    parser.add_argument(
        "--allow-redacted",
        type=int,
        default=0,
        metavar="N",
        help="accept up to N redacted lines, whose content and AI system are not checked; "
        "with more the verdict is INCOMPLETE",
    )
    add_checkpoint_args(parser)
    args = parser.parse_args()
    if args.system and args.tenant is not None:
        parser.error("--system and --tenant cannot be combined")
    if os.name == "nt":
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    if args.pubkey or args.checkpoints or args.tsa_ca or args.json or has_checkpoints(args.export):
        return checkpoint_main(args)
    try:
        receipts = receipts_from(args.receipt)
        anchor = anchor_from(args.anchor)
        with open_export(args.export) as f:
            tenant, count, head, span = verify(
                export_lines(f), NIL_UUID if args.system else args.tenant, args.head, receipts,
                anchor=anchor, full=args.full, system=args.system
            )
    except Exception as err:  # noqa: BLE001 - every failure is a FAIL verdict
        print(shown(f"FAIL: {err}"))
        return 1
    line = f"{count} events, tenant {tenant}, head {head.hex()}{notes(anchor, count, span)}"
    lacking = [gap_text(s) for s in span["sources"] if s["missing"]]
    if span["redacted"] > args.allow_redacted:
        lacking.insert(0, f"--allow-redacted {span['redacted']} accepts them")
    if lacking:
        print(shown(f"INCOMPLETE: {line}; " + "; ".join(lacking)))
        return 2
    print(shown(f"OK: {line}"))
    return 0


def notes(anchor: tuple[int, str] | None, count: int, span: dict) -> str:
    out = []
    if anchor is not None and count > 0:
        out.append(f"sequences {span['first']} to {span['last']} after anchor {anchor[0]}")
    if span["redacted"]:
        out.append(f"{span['redacted']} redacted: content and AI system not checked")
    if span["sources"]:
        out.append(f"{len(span['sources'])} sources")
    return "".join(f", {n}" for n in out)


if __name__ == "__main__":
    sys.exit(main())
