from __future__ import annotations

import hashlib
import json
import os

import pytest
from conftest import OTLP, run

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
SPAN = "00f067aa0ba902b7"


def attr(key: str, value: dict) -> dict:
    return {"key": key, "value": value}


def request(*spans: dict) -> dict:
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        attr("vitnum.ai_system", {"stringValue": "example-agent"}),
                        attr("service.name", {"stringValue": "agent"}),
                        attr("user.email", {"stringValue": "someone@example.com"}),
                    ]
                },
                "scopeSpans": [{"scope": {"name": "example.instrumentation", "version": "1.0"}, "spans": list(spans)}],
            }
        ]
    }


def span(**change) -> dict:
    return {
        "traceId": TRACE.upper(),
        "spanId": SPAN,
        "name": "chat example-model",
        "kind": 3,
        "startTimeUnixNano": "1766221200000000123",
        "endTimeUnixNano": "1766221201500000000",
        "status": {"code": 2, "message": "quoted input"},
        "attributes": [
            attr("gen_ai.operation.name", {"stringValue": "chat"}),
            attr("gen_ai.usage.input_tokens", {"intValue": "12"}),
            attr("gen_ai.request.temperature", {"doubleValue": 0.2}),
            attr("gen_ai.prompt", {"stringValue": "hello"}),
        ],
    } | change


CANONICAL = (
    '{"attributes":{"gen_ai.operation.name":"chat","gen_ai.request.temperature":0.2,'
    '"gen_ai.usage.input_tokens":12},"dropped_attributes":["gen_ai.prompt"],'
    '"dropped_resource_attributes":["user.email"],"end_time_unix_nano":"1766221201500000000",'
    '"kind":3,"name":"chat example-model","parent_span_id":null,'
    '"resource":{"service.name":"agent","vitnum.ai_system":"example-agent"},'
    '"scope":{"name":"example.instrumentation","version":"1.0"},"span_id":"00f067aa0ba902b7",'
    '"start_time_unix_nano":"1766221200000000123","status":{"code":2,"message":""},'
    '"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}'
)


def commit(tmp_path, body, *args: str):
    path = tmp_path / "request.json"
    path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return run(OTLP, str(path), *args)


def test_span_accepted(tmp_path):
    result = commit(tmp_path, request(span()))
    assert result.returncode == 0, result.stderr
    digest = hashlib.sha256(CANONICAL.encode()).hexdigest()
    assert result.stdout == f"otel-{TRACE}-{SPAN} example-agent {digest}\n"


def test_canonical_bytes(tmp_path):
    result = commit(tmp_path, request(span()), "--canonical")
    assert result.returncode == 0, result.stderr
    assert result.stdout == CANONICAL + "\n"


def test_capture_keeps_every_attribute(tmp_path):
    result = commit(tmp_path, request(span()), "--capture", "example-agent", "--canonical")
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout)
    assert record["attributes"]["gen_ai.prompt"] == "hello"
    assert record["resource"]["user.email"] == "someone@example.com"
    assert record["status"] == {"code": 2, "message": "quoted input"}
    assert record["dropped_attributes"] == []
    assert record["dropped_resource_attributes"] == []


def test_span_rejected_with_reason(tmp_path):
    result = commit(tmp_path, request(span(spanId="not-hex-span-id!"), span()))
    assert result.returncode == 0, result.stderr
    first, second = result.stdout.splitlines()
    assert first == "rejected invalid_span_id"
    assert second.startswith(f"otel-{TRACE}-{SPAN} example-agent ")


def test_span_without_ai_system_rejected(tmp_path):
    body = request(span())
    body["resourceSpans"][0]["resource"]["attributes"].pop(0)
    result = commit(tmp_path, body)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "rejected missing_ai_system\n"


def test_malformed_request_exits_1(tmp_path):
    result = commit(tmp_path, {"resourceSpans": "x"})
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == "invalid request: malformed resourceSpans\n"


def test_duplicate_key_exits_1(tmp_path):
    result = commit(tmp_path, '{"resourceSpans": [], "resourceSpans": []}')
    assert result.returncode == 1
    assert result.stderr == "invalid request: malformed JSON\n"


MARK = 123454321


def huge(field: str, digits: str) -> str:
    body = json.dumps(request(span(**{field: MARK})))
    return body.replace(str(MARK), digits)


def test_body_over_max_body_exits_1(tmp_path):
    result = commit(tmp_path, request(span()), "--max-body", "100")
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == "cannot read: larger than --max-body 100 bytes; vitnum refuses it with 413\n"


def test_max_body_defaults_to_one_mebibyte(tmp_path):
    body = json.dumps(request(span()))
    assert commit(tmp_path, body + " " * ((1 << 20) - len(body))).returncode == 0
    result = commit(tmp_path, body + " " * ((1 << 20) - len(body) + 1))
    assert result.returncode == 1
    assert result.stderr == f"cannot read: larger than --max-body {1 << 20} bytes; vitnum refuses it with 413\n"


@pytest.mark.parametrize(
    ("field", "digits", "reason"),
    [
        ("startTimeUnixNano", "9" * 900_000, "invalid_start_time"),
        ("kind", "-" + "9" * 900_000, "invalid_kind"),
        ("startTimeUnixNano", "1" + "0" * 400, "invalid_start_time"),
    ],
)
def test_huge_integer_is_rejected_quickly(tmp_path, field, digits, reason):
    path = tmp_path / "request.json"
    path.write_text(huge(field, digits), encoding="utf-8")
    result = run(OTLP, str(path), "--max-body", str(1 << 21), timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"rejected {reason}\n"


def test_huge_integer_double_is_rejected(tmp_path):
    body = json.dumps(request(span(attributes=[attr("gen_ai.request.temperature", {"doubleValue": MARK})])))
    path = tmp_path / "request.json"
    path.write_text(body.replace(str(MARK), "9" * 500_000), encoding="utf-8")
    result = run(OTLP, str(path), timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "rejected invalid_attributes\n"


@pytest.mark.skipif(os.name != "posix", reason="makes a FIFO")
def test_fifo_is_refused_at_once(tmp_path):
    os.mkfifo(tmp_path / "request.json")
    result = run(OTLP, str(tmp_path / "request.json"), timeout=10)
    assert result.returncode == 1
    assert result.stderr == "cannot read: not a regular file\n"
