# vitnum-verify

An offline verifier for vitnum audit records, and the spec of the format
it checks. vitnum keeps an append-only, hash-chained log of what AI
systems did, with signed and time-stamped checkpoints. This repository lets
an auditor check an export of that log without vitnum, its database or
access to its operator.

- `verify_chain.py`: checks a chain export, its checkpoints and their
  RFC 3161 time stamps.
- `evidence_pack.py`: builds a self-contained evidence pack from an export,
  and checks one against your own keys.
- `otlp_commitment.py`: recomputes the event vitnum stores for each span of
  an OpenTelemetry trace, so you can match your own copy of a trace to the
  chain ([below](#opentelemetry-spans)).
- [docs/evidence-format.md](docs/evidence-format.md): the format, the hash
  and signature encodings, and the verification algorithm, so you can
  write a verifier of your own.

The server is vitnum by Widgrens IT AB: [vitnum.eu](https://vitnum.eu).

## Install

Clone the repository, or copy the scripts. `verify_chain.py` and
`otlp_commitment.py` run on their own; `evidence_pack.py` runs the
`verify_chain.py` beside it.

Take the scripts from here, never from the export or pack you are checking.

## Requirements

- Python 3.10 or later, standard library only.
- OpenSSL 3.0 or later, as `openssl` on `PATH`, or named with `--openssl
  PATH`. It is never taken from the current directory or a relative `PATH`
  entry. Checkpoint signatures are checked with `openssl pkeyutl`
  (Ed25519) and time stamps with `openssl ts`. Without it the chain is
  still checked, but those checks are skipped and the verdict is at best
  INCOMPLETE.

## Usage

Check a whole export:

```sh
./verify_chain.py chain.jsonl
```

Check its checkpoints against the public keys you pinned (PEM, or the JSON
of `/.well-known/vitnum-checkpoint-keys`), the checkpoints you kept from
`GET /v1/checkpoints`, and the CA of the time-stamping authority:

```sh
./verify_chain.py chain.jsonl \
    --pubkey pinned-keys.json \
    --checkpoints kept-checkpoints.json \
    --tsa-ca tsa-ca.pem
```

`--pubkey` and `--checkpoints` can be repeated. `--tsa-untrusted PEM`
adds intermediate TSA certificates; `--max-stamp-delay SECONDS` (default
two days) bounds how long after `signed_at` a time stamp may be.

The verifier prints `ANCHOR: SEQ:HASH` for each checkpoint whose signature
it verified. An export of a range that starts after sequence 1 is checked
from such an anchor; add `--full` when your read key covers every AI
system, so no redacted line is accepted. With `ANCHOR` set to one of
those lines, such as `3:0668...98fc` in full:

```sh
./verify_chain.py range.jsonl --anchor "$ANCHOR" --full \
    --pubkey pinned-keys.json --checkpoints kept-checkpoints.json --tsa-ca tsa-ca.pem
```

With `--pubkey`, at least one checkpoint must be signed by a key you
pinned and match the chain, or the verdict is FAIL. The verifier reports
how many events come after the newest such checkpoint: no signature
covers them, only a receipt you kept.

An export read with a key scoped to some AI systems holds redacted lines,
whose content is not checked; it is at best INCOMPLETE until you accept
them with `--allow-redacted N`, N at least their number.

`--receipt SEQ:HASH` checks an event against a receipt you kept, `--head
HEX` the last event, and `--tenant UUID` the tenant. `--json` prints the
verdict and every check as JSON. Text from the export is printed with its
control characters escaped, so it cannot rewrite the verdict on your
terminal.

Build an evidence pack, then check it as its recipient, with your own keys
and TSA CA (`check` requires both and never uses the copies in the pack):

```sh
./evidence_pack.py build --export chain.jsonl --out pack \
    --checkpoints kept-checkpoints.json --pubkey pinned-keys.json --tsa-ca tsa-ca.pem --zip
./evidence_pack.py check pack --pubkey my-pinned-keys.json --tsa-ca my-tsa-ca.pem
```

For a pack of a range, pass `--anchor` (and `--full` or `--allow-redacted`)
to both `build` and `check`. `check` runs the verifier from an empty
directory, so nothing in the pack is run, and only once every file in the
pack is a regular file matching the manifest: a symlink, FIFO or device
in the pack fails it.

## Exit codes

`verify_chain.py` and `evidence_pack.py`:

| Code | Verdict |
|---|---|
| 0 | OK: every check ran and passed |
| 1 | FAIL: a check failed, or the invocation or a pack was bad |
| 2 | INCOMPLETE: none failed, but some were skipped for want of a key, a TSA CA or openssl, redacted lines were not accepted, or a source has a gap |

INCOMPLETE is not a pass.

## What a check proves and what it does not

- The chain check recomputes every payload hash and event hash and the
  links between events. It finds an edit, insertion, deletion or
  reordering of any event before the last one, unless the chain was
  recomputed from the changed event on. It does not find events cut from
  the end, or a chain rewritten by someone who can recompute it.
- A checkpoint signed by a key you pinned, and matching the chain, finds
  both: a rewritten chain no longer has the signed hash, and a cut one no
  longer reaches the signed sequence number. When the export lists its
  checkpoints, one you kept that it no longer lists was deleted. Events
  after the newest signed checkpoint are covered only by receipts you
  kept; the verifier reports how many there are.
- The trailer, with the event count and, in a file export, the number of
  checkpoint lines, is not signed. It catches a file cut short by
  accident, not one stripped on purpose: whoever removes events or
  checkpoint lines can rewrite the trailer to match. Only a checkpoint or
  receipt you hold yourself catches that, which is why `--pubkey` needs
  at least one signed checkpoint that matches the chain.
- An export of `GET /v1/export` states its range in the trailer, and its
  lines must be exactly that range, so a download that stopped early
  fails; a range rewritten on purpose, trailer and all, is caught only as
  above. One that failed while it streamed ends with an `{"error": ...}`
  line in place of the trailer, and fails.
- A valid RFC 3161 time stamp proves the checkpoint existed at its
  `genTime`, a time the operator cannot set. The signature alone does not
  date it: whoever holds the signing key chooses `signed_at`.
- A redacted line (an event of an AI system your read key does not cover)
  is checked only for its links, not its content or which AI system it
  belongs to. An export that holds any is at best INCOMPLETE unless you
  pass `--allow-redacted N`; `--full` refuses them all. Only an HTTP
  export may hold them.
- An event of envelope version 2 can name its source, one sending
  process, and its number within it. A number missing below a source's
  highest is a gap: an event the source sent that the chain does not hold.
  A gap makes the verdict at best INCOMPLETE; a source that reuses a
  number or sends for two AI systems fails. Events lost after a source's
  highest number do not show as a gap: the verifier lists each source with
  its highest number, when that event occurred and whether the source
  closed, to judge against the AI system's heartbeat interval. Events sent
  without a source, such as OpenTelemetry spans, are not counted.
- Pin the public keys out of band. Whoever can change the deployment can
  change what `/.well-known/vitnum-checkpoint-keys` says.
- An evidence pack proves nothing by itself; anyone can rebuild one. Its
  value is that the recipient can recheck every claim in it against keys
  they pinned.

The [spec](docs/evidence-format.md) states each of these in full.

## OpenTelemetry spans

vitnum ingests OpenTelemetry traces over OTLP/HTTP JSON and stores each
span as one event: `event_id` `otel-<trace id>-<span id>`, the AI system
named by the resource attribute `vitnum.ai_system`, and as content the
*canonical span* below. A `full` AI system stores the canonical span as
the payload; a `hashed` one stores only its SHA-256, with commitment
scheme `vitnum-otlp-span-sha256-v1`. Either way the event's
`payload_hash` in an export is the SHA-256 of the canonical span.

`otlp_commitment.py` recomputes it from your own copy of the request, an
`ExportTraceServiceRequest` in OTLP/JSON such as a line of the
OpenTelemetry Collector's file exporter:

```sh
./otlp_commitment.py request.json
# otel-4bf9...-00f0... example-agent 6c1e...    (event id, AI system, sha256)
./otlp_commitment.py request.json --canonical   # the canonical bytes instead
```

Find the event with that `event_id` in a verified export and compare its
`payload_hash`. A span vitnum would reject prints `rejected <reason>`
with vitnum's reason, such as `missing_ai_system` or `invalid_span_id`. A
request vitnum would refuse whole (HTTP 400) prints the reason on stderr
and exits 1, as does one larger than `--max-body BYTES` (default 1 MiB,
vitnum's default `max_body`; pass the server's own if it is set higher);
one nested too deeply for Python exits 2. What only the server knows is
not checked: whether the key may write for the AI system, its content
mode, event ids already stored, and the configured limits on spans per
request and payload size.

### Only metadata is kept by default

Unless content is captured, vitnum keeps only the attributes named as
metadata, in the span and its resource alike, and empties the status
message. An attribute is metadata when its key is one of

```
gen_ai.operation.name  gen_ai.provider.name  gen_ai.system
gen_ai.response.id  gen_ai.response.model  gen_ai.response.finish_reasons
gen_ai.agent.id  gen_ai.agent.name  gen_ai.conversation.id
gen_ai.tool.name  gen_ai.tool.type  gen_ai.tool.call.id
gen_ai.output.type  gen_ai.data_source.id  gen_ai.embeddings.dimension.count
gen_ai.transfer.mode  gen_ai.transfer.target.name  error.type
openinference.span.kind  traceloop.span.kind  traceloop.entity.name  traceloop.workflow.name
llm.model_name  llm.provider  llm.system
host.name  host.arch  os.type  vitnum.ai_system  vitnum.capture_content
```

or starts with one of `gen_ai.request.`, `gen_ai.usage.`,
`llm.token_count.`, `server.`, `service.`, `deployment.`, `telemetry.`,
`cloud.`, `k8s.` or `process.runtime.`, and its value is a scalar or an
array of scalars. The keys dropped are listed in the canonical span.

Content is captured only for a `full` AI system whose vitnum operator
turned capture on, and only when the span's resource does not set
`vitnum.capture_content`, or sets it to the boolean `true`. Pass
`--capture <AI system>` for each such system; the script applies
`vitnum.capture_content` as vitnum does.

### The canonical span

One JSON object per span:

| Key | Value |
|---|---|
| `trace_id`, `span_id` | lowercase hex |
| `parent_span_id` | lowercase hex, or `null` for a root span |
| `name` | the span name |
| `kind` | the OTLP span kind, an integer 0 to 5 |
| `start_time_unix_nano`, `end_time_unix_nano` | decimal strings |
| `status` | `{"code": <integer 0 to 255>, "message": <string>}`, `0` and `""` when absent; the message is `""` unless content is captured |
| `attributes` | the span attributes as an object, metadata only unless content is captured |
| `dropped_attributes` | the sorted keys removed from `attributes` |
| `resource` | the resource attributes as an object, filtered the same way |
| `dropped_resource_attributes` | the sorted keys removed from `resource` |
| `scope` | `{"name": <string>, "version": <string>}` |

An attribute value maps as: `stringValue` to a string, `boolValue` to a
boolean, `intValue` (a JSON integer or a decimal string, signed 64-bit) to
an integer, a finite `doubleValue` to a float, `arrayValue` to an array,
an empty value to `null`. Values that would otherwise look like another
type are tagged: `bytesValue` becomes `{"bytes": <base64 as sent>}`, a
`doubleValue` of `"NaN"`, `"Infinity"` or `"-Infinity"` becomes
`{"double": "NaN"}` and so on, and `kvlistValue` becomes
`{"kvlist": <object>}`. A key that appears twice in one list rejects the
span, as does nesting deeper than 32.

The bytes are vitnum's canonical JSON: object keys sorted by their UTF-8
bytes, no whitespace, strings as UTF-8 with only `"`, `\` and control
characters escaped (`\b \t \n \f \r`, others as `\u00XX` in upper case),
integers in decimal, floats in the shortest form that reads back the same
value, as a decimal (`0.2`, `100.0`) when that is no longer than the
exponent form and below 2^53, otherwise as `d.ddde<exp>` (`1.0e21`,
`1.0e-7`).

A `hashed` commitment is a plain SHA-256, not keyed: anyone holding the
same span can confirm it.

## Tests

```sh
pip install pytest
pytest
```

`tests/fixtures` holds a chain, checkpoints and exports made by
`tests/make_fixtures.py` with a throwaway Ed25519 key and a local
`openssl ts` TSA, both generated for these tests only, and crafted exports
that try to pass when they should not. Their private keys are not kept;
rerun the script to make new fixtures.

## Licence

MIT. See [LICENSE](LICENSE).
