#!/usr/bin/env -S python3 -I
"""Recompute the vitnum event of each span in an OTLP/JSON trace export.

Usage: otlp_commitment.py REQUEST.json [--capture SLUG]... [--canonical]

REQUEST.json is an ExportTraceServiceRequest in OTLP/JSON, such as a line
of the Collector's file exporter or what you sent to /v1/otlp/v1/traces.
For every span vitnum would accept this prints its event id, AI system and
the sha256 of its canonical form, which is the payload_hash vitnum stores
for a `hashed` AI system (commitment scheme vitnum-otlp-span-sha256-v1)
and for a `full` one. For every span vitnum rejects it prints
"rejected <reason>" with vitnum's reason. A request vitnum refuses whole
(400) prints the reason on stderr and exits 1, as does one larger than
--max-body BYTES (default 1 MiB, vitnum's default max_body; 413).

Only metadata attributes are kept and the status message is emptied, as
vitnum does; --capture SLUG keeps every attribute for that AI system, as
vitnum does for a `full` system whose operator turned content capture on,
unless the span's resource sets vitnum.capture_content to anything but
true. --canonical prints the canonical bytes instead of their hash.

What only the server knows is not checked: whether the key may write for
the AI system (system_out_of_scope, ai_system_not_found), its content mode
(content_mode_not_allowed), event ids already stored (event_id_conflict),
and the configured limits on the spans per request and the payload
(payload_too_large).

The canonical form is described in README.md of the vitnum-verify
repository, https://github.com/widgrensit/vitnum-verify.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import struct
import sys

MAX_DEPTH = 32
MAX_RESOURCE = 16384
MAX_SCOPE = 256
MAX_ID = 255
MAX_DOUBLE = ((1 << 53) - 1) << 971
MAX_BODY = 1 << 20
MAX_DIGITS = 400
BEYOND = 1 << 1100
DIGITS = re.compile(r"[0-9]+")
MISSING = object()

METADATA_KEYS = frozenset(
    (
        "gen_ai.operation.name",
        "gen_ai.provider.name",
        "gen_ai.system",
        "gen_ai.response.id",
        "gen_ai.response.model",
        "gen_ai.response.finish_reasons",
        "gen_ai.agent.id",
        "gen_ai.agent.name",
        "gen_ai.tool.name",
        "gen_ai.tool.type",
        "gen_ai.tool.call.id",
        "gen_ai.conversation.id",
        "gen_ai.output.type",
        "gen_ai.data_source.id",
        "gen_ai.embeddings.dimension.count",
        "gen_ai.transfer.mode",
        "gen_ai.transfer.target.name",
        "error.type",
        "openinference.span.kind",
        "traceloop.span.kind",
        "traceloop.entity.name",
        "traceloop.workflow.name",
        "llm.model_name",
        "llm.provider",
        "llm.system",
        "host.name",
        "host.arch",
        "os.type",
        "vitnum.ai_system",
        "vitnum.capture_content",
    )
)
METADATA_PREFIXES = (
    "gen_ai.request.",
    "gen_ai.usage.",
    "llm.token_count.",
    "server.",
    "service.",
    "deployment.",
    "telemetry.",
    "cloud.",
    "k8s.",
    "process.runtime.",
)
VALUE_KEYS = (
    "stringValue",
    "boolValue",
    "intValue",
    "doubleValue",
    "arrayValue",
    "kvlistValue",
    "bytesValue",
)


class Invalid(Exception):
    """A value vitnum refuses, which rejects the span it is in."""


class Malformed(Exception):
    """A request vitnum refuses whole with 400."""


def metadata_attribute(key: str) -> bool:
    return key in METADATA_KEYS or key.startswith(METADATA_PREFIXES)


def scalar(v) -> bool:
    return not isinstance(v, list) and not (isinstance(v, dict) and "kvlist" in v)


def flat(v) -> bool:
    return all(scalar(e) for e in v) if isinstance(v, list) else scalar(v)


def metadata(attrs):
    kept = {k: v for k, v in attrs.items() if metadata_attribute(k) and flat(v)}
    return kept, sorted((k for k in attrs if k not in kept), key=lambda k: k.encode("utf-8"))


def size(s: str) -> int:
    return len(s.encode("utf-8"))


def integer(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def digits(s, low: int, high: int) -> bool:
    return isinstance(s, str) and low <= size(s) <= high and DIGITS.fullmatch(s) is not None


def nanos(v):
    if digits(v, 1, 20):
        v = int(v)
    if integer(v) and 0 <= v < 2**64:
        return v
    raise Invalid


def int64(v):
    if isinstance(v, str) and v.startswith("-") and digits(v[1:], 1, 19):
        v = int(v)
    elif digits(v, 1, 19):
        v = int(v)
    if integer(v) and -(2**63) <= v < 2**63:
        return v
    raise Invalid


def value(v, depth):
    if depth > MAX_DEPTH:
        raise Invalid
    if v is None:
        return None
    if not isinstance(v, dict):
        raise Invalid
    present = [k for k in VALUE_KEYS if k in v]
    if not present:
        return None
    if len(present) > 1:
        raise Invalid
    kind = present[0]
    x = v[kind]
    if kind == "stringValue" and isinstance(x, str):
        return x
    if kind == "boolValue" and isinstance(x, bool):
        return x
    if kind == "intValue":
        return int64(x)
    if kind == "doubleValue":
        if isinstance(x, float):
            return x
        if integer(x) and abs(x) <= MAX_DOUBLE:
            return float(x)
        if x in ("NaN", "Infinity", "-Infinity"):
            return {"double": x}
    if kind == "bytesValue" and isinstance(x, str):
        return {"bytes": x}
    if kind == "arrayValue" and isinstance(x, dict):
        values = x.get("values", [])
        if isinstance(values, list):
            return [value(e, depth + 1) for e in values]
    if kind == "kvlistValue" and isinstance(x, dict):
        values = x.get("values", [])
        if isinstance(values, list):
            return {"kvlist": attributes(values, depth + 1)}
    raise Invalid


def attributes(kvs, depth=0):
    out = {}
    for kv in kvs:
        if not isinstance(kv, dict) or not isinstance(kv.get("key"), str) or kv["key"] in out:
            raise Invalid
        out[kv["key"]] = value(kv.get("value", {}), depth)
    return out


def hex_id(v, length):
    if not isinstance(v, str) or size(v) != length:
        raise Invalid
    low = v.lower()
    if any(c not in "0123456789abcdef" for c in low) or low == "0" * length:
        raise Invalid
    return low


def valid_id(v) -> bool:
    return (
        isinstance(v, str)
        and 0 < size(v) <= MAX_ID
        and not any(ord(c) < 32 or ord(c) == 127 for c in v)
    )


def listed(o, key):
    v = o.get(key, [])
    if v is None:
        return []
    if not isinstance(v, list):
        raise Malformed(key)
    return v


def obj(o, key):
    v = o.get(key, {})
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise Malformed(key)
    return v


def check(f, *args):
    try:
        return True, f(*args)
    except Invalid:
        return False, None


def start_time(v):
    n = nanos(v)
    if n == 0:
        raise Invalid
    return n


def parent(v):
    return None if v in ("", None) else hex_id(v, 16)


def text(v):
    if isinstance(v, str):
        return v
    raise Invalid


def span_kind(v):
    if integer(v) and 0 <= v <= 5:
        return v
    raise Invalid


def status(st):
    code = st.get("code", 0)
    if not (integer(code) and 0 <= code <= 255):
        raise Invalid
    return {"code": code, "message": text(st.get("message", ""))}


def span(s, scope):
    """The canonical span, or the reason vitnum rejects it, in the order
    vitnum checks the fields."""
    if not isinstance(s, dict):
        raise Malformed("spans")
    checks = [
        ("invalid_trace_id", check(hex_id, s.get("traceId", ""), 32)),
        ("invalid_span_id", check(hex_id, s.get("spanId", ""), 16)),
        ("invalid_parent_span_id", check(parent, s.get("parentSpanId", ""))),
        ("invalid_start_time", check(start_time, s.get("startTimeUnixNano", "0"))),
        ("invalid_end_time", check(nanos, s.get("endTimeUnixNano", "0"))),
        ("invalid_name", check(text, s.get("name", ""))),
        ("invalid_kind", check(span_kind, s.get("kind", 0))),
        ("invalid_status", check(status, obj(s, "status"))),
        ("invalid_attributes", check(attributes, listed(s, "attributes"))),
    ]
    if scope is None:
        return "scope_too_large"
    for code, (ok, _) in checks:
        if not ok:
            return code
    v = [x for _, (_, x) in checks]
    return {
        "trace_id": v[0],
        "span_id": v[1],
        "parent_span_id": v[2],
        "name": v[5],
        "kind": v[6],
        "start_time_unix_nano": str(v[3]),
        "end_time_unix_nano": str(v[4]),
        "status": v[7],
        "attributes": v[8],
        "scope": scope,
    }


def scoped(ss):
    if not isinstance(ss, dict):
        raise Malformed("scopeSpans")
    sc = obj(ss, "scope")
    name, version = sc.get("name", ""), sc.get("version", "")
    if not isinstance(name, str) or not isinstance(version, str):
        raise Malformed("scope")
    fits = size(name) <= MAX_SCOPE and size(version) <= MAX_SCOPE
    scope = {"name": name, "version": version} if fits else None
    return [(scope, s) for s in listed(ss, "spans")]


def resource_items(rs):
    """Each span of one resourceSpans: its canonical record with the AI
    system and the resource's capture flag, or the reason it is rejected."""
    if not isinstance(rs, dict):
        raise Malformed("resourceSpans")
    res = obj(rs, "resource")
    items = [span(s, scope) for ss in listed(rs, "scopeSpans") for scope, s in scoped(ss)]
    ok, attrs = check(attributes, listed(res, "attributes"))
    if not ok:
        return ["invalid_resource" for _ in items]
    if size(canonical(attrs)) > MAX_RESOURCE:
        return ["resource_too_large" for _ in items]
    system = attrs.get("vitnum.ai_system", MISSING)
    capture = attrs.get("vitnum.capture_content", True) is True
    out = []
    for item in items:
        if isinstance(item, str):
            out.append(item)
        elif system is MISSING:
            out.append("missing_ai_system")
        elif not valid_id(system):
            out.append("invalid_ai_system")
        else:
            out.append((system, capture, dict(item, resource=attrs)))
    return out


def record(span_record, keep):
    if keep:
        return dict(span_record, dropped_attributes=[], dropped_resource_attributes=[])
    kept, dropped = metadata(span_record["attributes"])
    res, res_dropped = metadata(span_record["resource"])
    return dict(
        span_record,
        attributes=kept,
        dropped_attributes=dropped,
        resource=res,
        dropped_resource_attributes=res_dropped,
        status=dict(span_record["status"], message=""),
    )


def otp_float(f: float) -> str:
    """OTP json's float form: the shortest digits that read back the same
    value, as a decimal when that is no longer than the scientific form and
    the magnitude is below 2^53, otherwise as d.ddde[-]x."""
    if f == 0.0:
        return "-0.0" if struct.pack(">d", f)[0] & 0x80 else "0.0"
    sign = "-" if f < 0 else ""
    r = repr(abs(f))
    mant, _, exp = r.partition("e")
    ip, _, fp = mant.partition(".")
    whole = ip + fp
    stripped = whole.lstrip("0")
    point = len(ip) + int(exp or 0) - (len(whole) - len(stripped))
    digits = stripped.rstrip("0") or "0"
    if point <= 0:
        dec = "0." + "0" * -point + digits
    elif point >= len(digits):
        dec = digits + "0" * (point - len(digits)) + ".0"
    else:
        dec = digits[:point] + "." + digits[point:]
    sci = digits[0] + "." + (digits[1:] or "0") + "e" + str(point - 1)
    return sign + (dec if len(dec) <= len(sci) and abs(f) < 2.0**53 else sci)


SHORT = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}


def string(s: str) -> str:
    out = []
    for ch in s:
        c = ord(ch)
        if c in SHORT:
            out.append(SHORT[c])
        elif c < 32:
            out.append(f"\\u{c:04X}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def canonical(v) -> str:
    """vitnum's canonical JSON: keys sorted by their UTF-8 bytes, no
    whitespace, strings and numbers as the server's JSON encoder writes them."""
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-8"))
        return "{" + ",".join(string(k) + ":" + canonical(v[k]) for k in keys) + "}"
    if isinstance(v, list):
        return "[" + ",".join(canonical(e) for e in v) + "]"
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return otp_float(v)
    return string(v)


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Malformed("JSON")
        out[k] = v
    return out


def finite(text: str) -> float:
    f = float(text)
    if f in (float("inf"), float("-inf")):
        raise Malformed("JSON")
    return f


def bounded(text: str) -> int:
    """A JSON integer: one too long to be in any range vitnum accepts reads as BEYOND, which is in none,
    so its cost stays linear."""
    if len(text) > MAX_DIGITS:
        return -BEYOND if text.startswith("-") else BEYOND
    return int(text)


def constant(_name: str):
    raise Malformed("JSON")


def utf8(doc) -> None:
    """OTP json refuses a lone surrogate escape such as \\ud800."""
    stack = [doc]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
        elif isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError:
                raise Malformed("JSON") from None


def decode(data: bytes):
    try:
        doc = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_float=finite,
            parse_int=bounded,
            parse_constant=constant,
        )
    except (UnicodeDecodeError, ValueError):
        raise Malformed("JSON") from None
    if not isinstance(doc, dict):
        raise Malformed("JSON")
    utf8(doc)
    return doc


def items(data: bytes):
    request = decode(data)
    return [i for rs in listed(request, "resourceSpans") for i in resource_items(rs)]


def read_request(path: str, limit: int) -> bytes:
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError("not a regular file")
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"larger than --max-body {limit} bytes; vitnum refuses it with 413")
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("request")
    ap.add_argument("--capture", action="append", default=[], metavar="SLUG")
    ap.add_argument("--canonical", action="store_true")
    ap.add_argument("--max-body", type=int, default=MAX_BODY, metavar="BYTES",
                    help=f"refuse a larger request, as vitnum does (default {MAX_BODY}, its default max_body)")
    args = ap.parse_args()
    try:
        data = read_request(args.request, args.max_body)
    except (OSError, ValueError) as e:
        print(f"cannot read: {e}", file=sys.stderr)
        return 1
    try:
        found = items(data)
    except Malformed as e:
        print("invalid request: malformed " + str(e), file=sys.stderr)
        return 1
    except RecursionError:
        print("cannot read: nested too deeply for this script", file=sys.stderr)
        return 2
    for item in found:
        if isinstance(item, str):
            print("rejected " + item, flush=True)
            continue
        system, capture, span_record = item
        rec = record(span_record, system in args.capture and capture)
        out = canonical(rec).encode("utf-8")
        event_id = f"otel-{rec['trace_id']}-{rec['span_id']}"
        if args.canonical:
            sys.stdout.buffer.write(out + b"\n")
            sys.stdout.flush()
        else:
            print(event_id, system, hashlib.sha256(out).hexdigest(), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
