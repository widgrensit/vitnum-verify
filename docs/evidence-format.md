# vitnum evidence format

Version 2 of this document; it adds envelope version 2 (section 2.2) and
sources (section 3.1). This is everything an auditor needs to check vitnum evidence
with a verifier of their own. `verify_chain.py` in the vitnum-verify
repository (https://github.com/widgrensit/vitnum-verify) is one such
verifier; where it and this document disagree, this document is meant and
the script has a bug.

All hashes are SHA-256. Hex is lowercase. Base64 is standard (RFC 4648
section 4) with padding. Timestamps written by vitnum are RFC 3339 in UTC
with exactly six fraction digits and `Z`, such as
`2026-12-20T09:00:00.000000Z`.

## 1. Fields

A *field* is how every string or byte value enters a hash or a signature:

```
field(bytes)  = 0x01 || uint32_be(len(bytes)) || bytes
absent        = 0x00
```

So an absent value and an empty one differ, and no value can run into the
next. Strings are their UTF-8 bytes.

## 2. Event hash

### 2.1 Envelope version 1

```
event_hash = SHA-256(
    field("vitnum-event") || 0x01 ||
    field(tenant_id) || field(stream) || field(decimal(sequence_num)) ||
    field(event_id) || field(ai_system_id) || field(kind) ||
    field(occurred_at) || field(received_at) ||
    opt(trace_id) || opt(parent_event_id) ||
    field(content_mode) || opt(payload_hash) || opt(commitment_scheme) ||
    field(prev_hash)
)
```

`opt(x)` is `field(x)`, or `absent` when `x` is null. `tenant_id` and
`ai_system_id` are UUIDs, lowercase with hyphens. `decimal(n)` is the
base-10 ASCII form, no sign, no leading zeros. `payload_hash` and
`prev_hash` are the 32 raw bytes, not hex. `prev_hash` of the first event
is 32 zero bytes.

`content_mode` decides the content:

| Mode | `payload` | `payload_hash` | `commitment_scheme` |
|---|---|---|---|
| `full` | base64 of the stored bytes, or null when stored apart or erased | SHA-256 of those bytes | null |
| `hashed` | null | the client's hash | the client's scheme, or null |
| `none` | null | null | null |

For `full` with a payload, recompute `payload_hash` from the decoded
bytes; the base64 must be canonical (re-encoding the bytes gives the same
text). For `full` with `payload` null, the content is not checked: it is
stored apart in the content store (`payload_hash` is then a SHA-256 the
verifier can check only if it is given the content) or was erased; the
`payload_hash` is still required and must be 64 lowercase hex digits.

`stream` names the chain within the tenant: `main` today, and an AI
system's own chain once a tenant has one per AI system.

### 2.2 Envelope version 2

Version 2 also hashes the event's source and its number within that source
(section 3.1), before `prev_hash`:

```
event_hash = SHA-256(
    field("vitnum-event") || 0x02 ||
    field(tenant_id) || field(stream) || field(decimal(sequence_num)) ||
    field(event_id) || field(ai_system_id) || field(kind) ||
    field(occurred_at) || field(received_at) ||
    opt(trace_id) || opt(parent_event_id) ||
    field(content_mode) || opt(payload_hash) || opt(commitment_scheme) ||
    opt(source) || opt(decimal(source_seq)) ||
    field(prev_hash)
)
```

`source` is 26 characters of lowercase base32 (`a` to `z`, `2` to `7`),
chosen at random when the source starts, and nothing else: no host name
or anything that could be personal data. `source_seq` is an integer from
1. An event has both or neither; with neither, both are `absent`.

### 2.3 System chain

Installation-wide operator actions (ADR 0002, ADR 0005) are recorded in a
system chain. It has the same envelope version 2 fields and version byte,
hashed with a different tag, `vitnum-system-event`:

```
event_hash = SHA-256(
    field("vitnum-system-event") || 0x02 ||
    ...the fields of section 2.2 in the same order...
)
```

The tag is part of the chain's domain: a tenant chain hashes with
`vitnum-event`, a system chain with `vitnum-system-event`, and an event
hash from one is never valid in the other. In a system chain:
`hash_version` is 2; `tenant_id` and `ai_system_id` are the nil UUID
`00000000-0000-0000-0000-000000000000`; `stream` is `system`; and there is
no `source` or `source_seq` (both `absent`). System chain events are never
redacted. Checkpoints for the system chain use section 5 unchanged with
the nil UUID as `tenant_id`.

## 3. Chain rules

A tenant has one chain. For the events sorted by `sequence_num`:

1. the first has `sequence_num` 1 and each next one the one before plus 1;
2. every event's `prev_hash` is the `event_hash` of the one before, or 32
   zero bytes for the first;
3. every event's `event_hash` is the hash of section 2 over its own fields;
4. `hash_version` is 1 or 2 for every event (no other version exists),
   and never goes down along the chain;
5. every event has the tenant id of the chain.

Rules 1 to 3 catch an edit, insertion, deletion or reordering of any event
before the last one, by anyone who does not recompute every hash after it.
They do not catch a chain recomputed from an edited event on, nor events
cut from the end. Section 5 and 6 do.

### 3.1 Sources

Rules 1 to 3 prove nothing about events that never arrived. A *source*, one
sending process such as an SDK instance from start to stop, numbers the
events it sends 1, 2, 3 and so on, with no gaps, and an event keeps its
number through every retry. For the events of each source in an export:

6. they all have the same `ai_system_id`;
7. no two have the same `source_seq`;
8. their `source_seq` values are every number from 1 to the highest one.

Events of one source may sit in any order in the chain, since concurrent
sends arrive in any order. Rules 6 and 7 fail the export. A number missing
under rule 8 is a *gap*: an event the source sent that the chain does not
hold. A gap proves no change to the chain, only that something sent never
arrived, so it does not fail the export; it makes the verdict no better
than INCOMPLETE, and a verifier reports each source with a gap and its
missing numbers.

A range export (an `anchor` other than `null`, section 4.3) may start after
a source's first events, so there rule 8 runs from the lowest number the
export holds for that source. A read key covers whole AI systems, so by
rule 6 a source's events are all redacted lines or none; an event of the
key's own AI systems that the server shows as redacted (section 4.2) then
shows as a gap.

Numbering shows no loss after a source's highest number. For that a
source sends `vitnum.heartbeat` events (content mode `none`) at an interval
its AI system declares, and `vitnum.source_closed` last when it stops
cleanly. They are events like any other: a verifier reports, for each
source, its AI system, highest number, the `occurred_at` of its event with
that number, and whether it holds a `vitnum.source_closed` event. Whether
that is recent enough is for the reader to judge against the interval.

## 4. Export format

An export is JSON lines: UTF-8, one JSON object per line, and `\n` ends
every line, the last one too. No line holds `\r`, so a line ended by
`\r\n` or by `\r` alone is refused, and no line is empty or whitespace
only. A number too large for an IEEE 754 double, such as `1e400`, is
refused as `Infinity` is.

vitnum writes two kinds: a *file export*, written on the vitnum host by its
operator, always of the whole chain, and an *HTTP export*
(`GET /v1/export`), of the whole chain or a range of it, for a read key.
Their lines come in this order:

1. zero or more checkpoint lines, `{"checkpoint": C}`, oldest first, where
   `C` is a checkpoint object (section 5); only a file export has them;
2. one line per event, in sequence order: an event line, or in an HTTP
   export a redacted line (section 4.2);
3. one trailer line (section 4.3), or, when an HTTP export failed after it
   started, one error line in its place (section 4.4).

### 4.1 Event lines

An event line of version 1 holds exactly these keys: `hash_version`,
`tenant_id`, `stream`, `sequence_num`, `event_id`, `ai_system_id`,
`occurred_at`, `received_at`, `trace_id`, `parent_event_id`, `kind`,
`content_mode`, `payload` (base64 or null), `payload_hash` (hex or null),
`commitment_scheme`, `prev_hash` (hex), `event_hash` (hex).
`sequence_num` and `hash_version` are JSON integers; `trace_id`,
`parent_event_id` and `commitment_scheme` are strings or null. An event
line of version 2 holds exactly those keys and `source` and `source_seq`:
both null, or a string as section 2.2 says and a JSON integer from 1.

### 4.2 Redacted lines

A read key scoped to some AI systems gets every event of the other AI
systems as a redacted line, so the chain still links. It holds exactly:

```json
{"sequence_num": 7, "prev_hash": "<hex>", "event_hash": "<hex>", "redacted": true}
```

`sequence_num` is a JSON integer, `prev_hash` and `event_hash` 64
lowercase hex digits, and `redacted` the JSON `true`. A line holding the
key `redacted` is a redacted line, and any other key or value fails it.
Its `event_hash` cannot be recomputed, so the verifier checks only rules 1
and 2 of section 3 for it: its `sequence_num` follows the one before and
its `prev_hash` is the `event_hash` before it. The next event must then
link to its `event_hash`, which is taken as stated, also for receipts and
checkpoints at its sequence number. Nothing about what it stands for is
checked: not its content, not its tenant, not which AI system it came
from. So a server could show an event of the key's own AI systems as
redacted, with its true hashes, and the export would still pass. A
verifier must report how many redacted lines it read, must give no
verdict better than INCOMPLETE for an export that holds any unless the
auditor accepts that many (`verify_chain.py --allow-redacted N`), and must
offer to refuse them all (`verify_chain.py --full`) for a key that covers
every AI system. Only an HTTP export holds redacted lines: a file export
that holds one is refused.

### 4.3 Trailer

A file export ends with:

```json
{"trailer": {"tenant_id": T, "count": N, "checkpoints": K}}
```

An HTTP export ends with:

```json
{"trailer": {"tenant_id": T, "count": N, "from_seq": F, "to_seq": L,
             "anchor": A, "redacted": R}}
```

| Key | Value |
|---|---|
| `tenant_id` | the tenant's UUID |
| `count` | the number of event lines, redacted ones included |
| `checkpoints` | the number of checkpoint lines |
| `from_seq`, `to_seq` | the first and last sequence numbers of the range, bounded by the head when the export started; an empty chain gives 1 and 0 |
| `anchor` | `null` when the range starts at 1, otherwise `{"sequence_num": S - 1, "event_hash": "<hex>"}`, where `S` is the first exported event's `sequence_num` and the hash its stored `prev_hash` |
| `redacted` | the number of redacted lines |

`count`, `checkpoints`, `from_seq`, `to_seq` and `redacted` are JSON
integers: `true` or `1.0` is the wrong type. A trailer holds exactly the
keys of one of the two shapes; one with a key missing or extra is refused.
Its shape says which export it ends, and so which lines may come before
it: checkpoint lines only in a file export, redacted lines only in an
HTTP export.

The trailer is not signed. It catches an export cut short by accident,
such as a download that stopped, not one cut or stripped on purpose:
whoever removes lines can rewrite the trailer to match. Only a checkpoint
or receipt the auditor holds independently of the export catches that
(sections 5.3 and 7). The `anchor` in it is the server's word too: a
range that starts after 1 is checked from an anchor the verifier is given
by someone who holds it (a checkpoint or receipt, section 5.3), and the
trailer's `anchor` must be that one.

### 4.4 Error line

An HTTP export streams its lines as it reads them, so once the status is
sent a failure can only be told in the body. It then ends with
`{"error": CODE}` in place of the trailer, after the lines already sent:

| `CODE` | Cause |
|---|---|
| `export_interrupted` | the database failed, or the export crashed |
| `key_revoked` | the read key was revoked during the export (it is checked again every few seconds while the export runs) |
| `export_timeout` | the export ran longer than the configured maximum |

Such an export is incomplete: a verifier must fail it, whatever came
before.

### 4.5 What a verifier refuses

A verifier must refuse: a key missing or extra in an event line or a
redacted line, a duplicate key in any object, a value of the wrong JSON
type, `NaN` or `Infinity` or a number too large for a double, a line not
ended by `\n` or holding `\r`, an empty or whitespace-only line, a line
after the trailer, a checkpoint line after an event line, an error line,
no trailer, and a trailer:

0. that does not hold exactly the keys of a file export's or an HTTP
   export's trailer (section 4.3), or that follows a line its shape does
   not allow: a redacted line before a file export's trailer, a
   checkpoint line before an HTTP export's;
1. whose `count` is not the number of event lines, redacted lines
   included;
2. of a file export, whose `checkpoints` is not the number of checkpoint
   lines, whether or not the verifier was asked to check checkpoints;
3. whose `from_seq` is not the first event's `sequence_num`, or `to_seq`
   not the last one's, when it has events;
4. that has one of `from_seq` and `to_seq` without the other, or whose
   lines are not exactly the sequence numbers `from_seq` to `to_seq` in
   order: `count` must be `to_seq - from_seq + 1` when `to_seq >=
   from_seq >= 1`, and 0 for the empty chain (`from_seq` 1, `to_seq` 0);
   any other range is refused;
5. of an HTTP export, whose `redacted` is not the number of redacted
   lines;
6. whose `anchor` is not `null` and is not the anchor the verifier was
   given, or that states one when none was given: a stated anchor holds
   exactly `sequence_num`, a JSON integer (`3.0` is the wrong type), and
   `event_hash`, a string;
7. whose tenant is not the events' tenant.

These rules catch an export cut short or garbled by accident. They do not
catch lines removed on purpose, by someone who also rewrites the unsigned
trailer to match; section 7 says what does.

A checkpoint's `version` is a JSON integer too. Checkpoints are read
before the events when a file export is made, so every checkpoint in it
names an event in it.

An export is written unchecked: its verdict is the verifier's alone.

## 5. Checkpoints

vitnum signs a tenant's head periodically (daily by default) and on
demand. It signs only after checking every event since the previous
checkpoint against rules 1 to 3, starting from the previous checkpoint's
`event_hash`, so each checkpoint extends the one before.

A checkpoint object, as `GET /v1/checkpoints` returns it and an export
writes it, holds exactly:

| Key | Value |
|---|---|
| `tenant_id` | UUID |
| `sequence_num` | integer, the head's sequence number, from 1 |
| `event_hash` | hex, the head's event hash |
| `anchor` | `"<sequence_num>:<event_hash>"`, the two fields above as one string; not signed |
| `signed_at` | RFC 3339 as above |
| `version` | `1`, the encoding below |
| `algorithm` | `"ed25519"` |
| `key_id` | 16 hex digits: the first 8 bytes of SHA-256 of the raw 32-byte public key |
| `signature` | base64 of the 64-byte Ed25519 signature |
| `timestamps` | list of `{"tsa_url", "gen_time", "token"}`; `token` is base64 DER |

### 5.1 Signed encoding, version 1

```
message = field("vitnum-checkpoint") || 0x01 ||
          field(tenant_id) || field(decimal(sequence_num)) ||
          field(event_hash as 32 raw bytes) || field(signed_at) || field(key_id)
signature = Ed25519-Sign(private_key, message)        (RFC 8032, pure Ed25519)
```

`signed_at` and `key_id` are the exact strings of the object.

### 5.2 Public keys

The signing key is a file on the vitnum host, never in the database. Its
public key, and those of keys it replaced, are served unauthenticated at
`GET /.well-known/vitnum-checkpoint-keys`:

```json
{"keys": [{"key_id": "...", "algorithm": "ed25519", "status": "current",
           "public_key": "<base64 of 32 raw bytes>",
           "public_key_pem": "-----BEGIN PUBLIC KEY-----..."},
          {"key_id": "...", "algorithm": "ed25519", "status": "retired",
           "retired_at": "2026-12-20T09:00:00.000000Z", "public_key": "...",
           "public_key_pem": "..."}]}
```

Retired keys stay in the list with `status: "retired"` and `retired_at`,
so old checkpoints still verify. Keys are rotated when one may have
leaked, and whoever holds a leaked key can sign any head with any
`signed_at`. So a checkpoint signed by a retired key counts only when
`signed_at` is before `retired_at` and a valid time stamp (section 6) has
a `genTime` before `retired_at`; without a TSA CA to check the time stamp
with, the check cannot be made and the verdict is INCOMPLETE. Pin the keys
out of band, when you start relying on a deployment, and verify against
your pinned copy: whoever can change the deployment can change what this
endpoint says.

### 5.3 Checking a checkpoint

1. The object has exactly the keys above, `version` 1 and `algorithm`
   `ed25519`, and `anchor` is `sequence_num` and `event_hash` joined by
   `:`.
2. `tenant_id` is the chain's tenant.
3. A pinned public key has the `key_id`, and the signature verifies over
   `message` with it. A retired key also needs a time stamp from before
   its `retired_at` (section 5.2).
4. The chain holds an event at `sequence_num` and its `event_hash` is the
   checkpoint's. An export that ends before `sequence_num` lost events from
   its end; a different hash means the chain was rewritten at or before
   `sequence_num`, even if rules 1 to 3 hold.
5. A checkpoint you kept from earlier and that the export does not list
   was deleted from vitnum's database.

A checkpoint that passes rule 3 is a trusted starting point: an export of
a range that begins at `sequence_num + 1` is checked from it, by giving its
`anchor` as the range's anchor (`verify_chain.py --anchor`). The verifier
prints `ANCHOR: <anchor>` for every checkpoint whose signature it verified,
of the tenant it established from the chain or `--tenant`. Checked against
such a range, a checkpoint at the anchor's sequence number must have the
anchor's hash, and one before it cannot be checked: its `chain_match` is
skipped, so the verdict is at best INCOMPLETE.

An export from `GET /v1/export` holds no checkpoint lines and its trailer
no `checkpoints` count; checkpoints kept from `GET /v1/checkpoints` are
then checked against the chain only, not against the export's list.

A system-chain export uses the file export layout with the nil UUID as
the trailer `tenant_id`, no redacted lines and no `source` on any event.
`verify_chain.py --system` checks it with the system tag of section 2.3,
requires those fields on every event, and refuses a mixed or
tenant-tagged export; without `--system` a system-chain export fails, and
`--system` cannot be combined with `--tenant`.

## 6. Time stamps (RFC 3161)

Each checkpoint is sent to every configured time-stamping authority (TSA)
as an RFC 3161 `TimeStampReq`: version 1, message imprint SHA-256 of
`message` (section 5.1), a random 64-bit nonce, `certReq` true. vitnum
checks the answer before storing the `TimeStampToken` (CMS `SignedData`
over a `TSTInfo`): imprint, nonce, signed attributes (content type,
message digest, ESS signing certificate), the signature, the certificate
chain to the configured CA, and a critical `timeStamping` extended key
usage on the TSA certificate.

To check a token yourself:

```sh
# message.bin: the bytes of section 5.1; token.der: the token field, base64-decoded
openssl ts -verify -data message.bin -in token.der -token_in -CAfile tsa-ca.pem
openssl ts -reply -in token.der -token_in -text   # genTime and the TSA
```

Check the certificate chain at the token's `genTime` (`openssl ts -verify
-attime`), not now: a TSA certificate that expired since still proves
what it signed while it was valid.

A valid token proves `message`, and so the chain's head, existed at the
token's `genTime`, a time vitnum's operator cannot set. The operator does
choose `signed_at`, and whoever holds the signing key can sign a head with
any `signed_at` and then get a fresh token for it. So a verifier must also
refuse a time stamp when:

1. the `gen_time` written beside the token is not the token's own
   `genTime`, to the microsecond (`gen_time` is a copy for reading, never
   evidence);
2. its `genTime` is more than 5 minutes before `signed_at`, which allows
   for clock skew between vitnum and the TSA;
3. its `genTime` is more than a stated delay after `signed_at`: two days
   by default, enough for vitnum's retries through a TSA outage.
   `verify_chain.py --max-stamp-delay` changes it.

When you give a TSA CA, a checkpoint with no time stamp fails: it proves
nothing about when it was signed. A TSA outage leaves the checkpoint
signed and without a token; vitnum retries.

## 7. Verification algorithm

Given an export, your pinned public keys, the checkpoints you kept, and
your TSA CA certificates:

1. Read the export as section 4, collecting checkpoint lines. Choose the
   chain kind: a tenant chain (the default, or `--tenant`), or a system
   chain (`--system`, section 2.3), which selects the hash tag and the
   required nil-UUID fields.
2. Walk the events applying section 3, sources included (a system chain
   has none), remembering the event hash at
   every sequence number a checkpoint (from the export or kept) names.
3. Check the trailer.
4. Check every checkpoint, exported and kept, as section 5.3.
5. Check every time stamp as section 6.
6. Given pinned public keys, require at least one checkpoint, exported or
   kept, that passes rules 3 and 4 of section 5.3: signed by a pinned key
   and matching the chain. Without one the verdict is FAIL: anyone can
   recompute a chain and its trailer, so nothing else ties the export to
   vitnum. Report how many events come after the newest such checkpoint;
   no signature covers them, only receipts you hold.
7. The verdict is OK only when every check ran and passed, FAIL when any
   check failed, and INCOMPLETE when none failed but some could not run,
   for want of a public key, a TSA CA or a tool, when the export holds
   redacted lines the auditor did not accept (section 4.2), or when a
   source has a gap (section 3.1). INCOMPLETE is
   not a pass: `verify_chain.py` exits 0 for OK, 1 for FAIL and 2 for
   INCOMPLETE. Report each check on its own: a chain that fails at event
   57 with a matching checkpoint at 50 shows the change came after 50.

Every value in an export is the operator's text. A verifier that prints
one escapes its control characters, so that it cannot move the cursor or
hide a line of the verifier's own; `verify_chain.py` and
`evidence_pack.py` escape every character Python does not count as
printable, as `repr` does. A verifier runs `openssl`, or any tool, from
an absolute path it found outside the current directory, never one the
export or pack could supply.

Receipts returned by `POST /v1/events` (`sequence_num`, `event_hash`) are
unsigned checkpoints of one event: check them as step 4 without the
signature.

## 8. Evidence pack

`evidence_pack.py build` and `check` take `--system` for a system-chain
export (section 2.3), passed to the verifier.

`evidence_pack.py build` writes a directory:

| Path | Content |
|---|---|
| `evidence/chain.jsonl` | the export, as given |
| `evidence/checkpoints-N.json` | checkpoints you kept, as given |
| `evidence/pubkey-N.pem` or `.json` | the public keys the builder checked against, for reference only |
| `evidence/tsa-ca.pem`, `evidence/tsa-untrusted.pem` | the builder's TSA certificates, for reference only |
| `evidence/tokens/checkpoint-S-I.tsr` | each time-stamp token, DER |
| `verification.json` | `verify_chain.py --json` over the files above |
| `report.html` | a self-contained report: no scripts, no external assets |
| `manifest.json` | format `vitnum-evidence-pack-1`, `created_at`, the builder's verdict, the verifier's SHA-256, and the SHA-256 and size of every file above |
| `SHA256SUMS` | the same hashes, plus the manifest's, for `sha256sum -c` |

`evidence_pack.py check DIR --pubkey KEYS --tsa-ca PEM`
recomputes the hashes, reading no file past the size the manifest gives
it, and fails a pack with any entry that is not a regular file or a
directory (a symlink, a FIFO, a device), or any file missing, unlisted or
not matching the manifest. Only then does it rerun the verifier on the
packed export and checkpoints, against the recipient's own public keys and
TSA CA, which it requires. It never uses the keys, certificates or arguments in the pack:
whoever builds a pack chooses those, and could pack a forged export with
a key of their own. It prints the key ids and CA fingerprints it used and
warns when the pack's copies differ. It runs the verifier from a new empty
directory, with absolute paths, so no file in the pack can stand in for a
tool. For a pack of a range, the recipient passes `--anchor` (and `--full`
or `--allow-redacted`) to `check` as to the verifier: the anchor is trust
too, so the pack's is never used. The pack proves nothing by itself:
anyone can rebuild it. Its value is that a recipient can recheck every
claim in it from the raw files, against keys they pinned, with tools they
trust.
