# vitnum evidence format

Version 1. This is everything an auditor needs to check vitnum evidence
with a verifier of their own. `verify_chain.py` in this repository is one such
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

## 2. Event hash, envelope version 1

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
| `full` | base64 of the stored bytes | SHA-256 of those bytes | null |
| `hashed` | null | the client's hash | the client's scheme, or null |
| `none` | null | null | null |

For `full`, recompute `payload_hash` from the decoded bytes; the base64
must be canonical (re-encoding the bytes gives the same text).

## 3. Chain rules

A tenant has one chain. For the events sorted by `sequence_num`:

1. the first has `sequence_num` 1 and each next one the one before plus 1;
2. every event's `prev_hash` is the `event_hash` of the one before, or 32
   zero bytes for the first;
3. every event's `event_hash` is the hash of section 2 over its own fields;
4. `hash_version` is 1 for every event (no other version exists), and
   never goes down along the chain;
5. every event has the tenant id of the chain.

Rules 1 to 3 catch an edit, insertion, deletion or reordering of any event
before the last one, by anyone who does not recompute every hash after it.
They do not catch a chain recomputed from an edited event on, nor events
cut from the end. Section 5 and 6 do.

## 4. Export format

An export is JSON lines (UTF-8, one JSON object per line, `\n` ends each),
in this order:

1. zero or more checkpoint lines, `{"checkpoint": C}`, oldest first, where
   `C` is a checkpoint object (section 5);
2. one line per event, in sequence order;
3. one trailer line, `{"trailer": {"tenant_id": T, "count": N,
   "checkpoints": K}}`.

An event line holds exactly these keys: `hash_version`, `tenant_id`,
`stream`, `sequence_num`, `event_id`, `ai_system_id`, `occurred_at`,
`received_at`, `trace_id`, `parent_event_id`, `kind`, `content_mode`,
`payload` (base64 or null), `payload_hash` (hex or null),
`commitment_scheme`, `prev_hash` (hex), `event_hash` (hex).
`sequence_num` and `hash_version` are JSON integers; `trace_id`,
`parent_event_id` and `commitment_scheme` are strings or null.

A verifier must refuse: a key missing or extra, a duplicate key in any
object, a value of the wrong JSON type, `NaN` or `Infinity`, a line after
the trailer, a checkpoint line after an event line, no trailer, a trailer
whose `count` is not the number of event lines or whose `checkpoints` is
not the number of checkpoint lines (an absent `checkpoints` counts as 0,
so an export with checkpoint lines must state it), and a trailer tenant
that is not the events' tenant. `count`, `checkpoints` and a checkpoint's
`version` are JSON integers: `true` or `1.0` is the wrong type. Checkpoints are read before the events when the
export is made, so every checkpoint in an export names an event in it.

The export is written unchecked: its verdict is the verifier's alone.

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

1. Read the export as section 4, collecting checkpoint lines.
2. Walk the events applying section 3, remembering the event hash at
   every sequence number a checkpoint (from the export or kept) names.
3. Check the trailer.
4. Check every checkpoint, exported and kept, as section 5.3.
5. Check every time stamp as section 6.
6. The verdict is OK only when every check ran and passed, FAIL when any
   check failed, and INCOMPLETE when none failed but some could not run,
   for want of a public key, a TSA CA or a tool. INCOMPLETE is not a pass:
   `verify_chain.py` exits 0 for OK, 1 for FAIL and 2 for INCOMPLETE.
   Report each check on its own: a chain that fails at event 57 with a
   matching checkpoint at 50 shows the change came after 50.

Receipts returned by `POST /v1/events` (`sequence_num`, `event_hash`) are
unsigned checkpoints of one event: check them as step 4 without the
signature.

## 8. Evidence pack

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
recomputes the hashes and reruns the verifier on the packed export and
checkpoints, against the recipient's own public keys and TSA CA, which it
requires. It never uses the keys, certificates or arguments in the pack:
whoever builds a pack chooses those, and could pack a forged export with
a key of their own. It prints the key ids and CA fingerprints it used and
warns when the pack's copies differ. For a pack of a range, the recipient
passes `--anchor` (and `--full`) to `check` as to the verifier: the
anchor is trust too, so the pack's is never used. The pack proves nothing by itself:
anyone can rebuild it. Its value is that a recipient can recheck every
claim in it from the raw files, against keys they pinned, with tools they
trust.
