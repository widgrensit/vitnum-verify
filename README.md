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
- [docs/evidence-format.md](docs/evidence-format.md): the format, the hash
  and signature encodings, and the verification algorithm, so you can
  write a verifier of your own.

The server is vitnum by Widgrens IT AB: [vitnum.eu](https://vitnum.eu).

## Install

Clone the repository, or copy the scripts. `verify_chain.py` runs on its
own; `evidence_pack.py` runs the `verify_chain.py` beside it.

Take the scripts from here, never from the export or pack you are checking.

## Requirements

- Python 3.10 or later, standard library only.
- OpenSSL 3.0 or later, as `openssl` on `PATH`. Checkpoint signatures are
  checked with `openssl pkeyutl` (Ed25519) and time stamps with
  `openssl ts`. Without it the chain is still checked, but those checks
  are skipped and the verdict is at best INCOMPLETE.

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

`--receipt SEQ:HASH` checks an event against a receipt you kept, `--head
HEX` the last event, and `--tenant UUID` the tenant. `--json` prints the
verdict and every check as JSON.

Build an evidence pack, then check it as its recipient, with your own keys
and TSA CA (`check` requires both and never uses the copies in the pack):

```sh
./evidence_pack.py build --export chain.jsonl --out pack \
    --checkpoints kept-checkpoints.json --pubkey pinned-keys.json --tsa-ca tsa-ca.pem --zip
./evidence_pack.py check pack --pubkey my-pinned-keys.json --tsa-ca my-tsa-ca.pem
```

For a pack of a range, pass `--anchor` (and `--full`) to both `build` and
`check`.

## Exit codes

Both scripts:

| Code | Verdict |
|---|---|
| 0 | OK: every check ran and passed |
| 1 | FAIL: a check failed, or the invocation or a pack was bad |
| 2 | INCOMPLETE: none failed, but some were skipped for want of a key, a TSA CA or openssl |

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
  checkpoints, one you kept that it no longer lists was deleted. The
  trailer counts the checkpoint lines, so an export stripped of them
  fails even when checked without keys.
- An export of `GET /v1/export` that failed while it streamed ends with
  an `{"error": ...}` line in place of the trailer, and fails.
- A valid RFC 3161 time stamp proves the checkpoint existed at its
  `genTime`, a time the operator cannot set. The signature alone does not
  date it: whoever holds the signing key chooses `signed_at`.
- A redacted line (an event of an AI system your read key does not cover)
  is checked only for its links, not its content or which AI system it
  belongs to. `--full` refuses them.
- Pin the public keys out of band. Whoever can change the deployment can
  change what `/.well-known/vitnum-checkpoint-keys` says.
- An evidence pack proves nothing by itself; anyone can rebuild one. Its
  value is that the recipient can recheck every claim in it against keys
  they pinned.

The [spec](docs/evidence-format.md) states each of these in full.

## Tests

```sh
pip install pytest
pytest
```

`tests/fixtures` holds a chain, checkpoints and exports made by
`tests/make_fixtures.py` with a throwaway Ed25519 key and a local
`openssl ts` TSA, both generated for these tests only. Their private keys
are not kept; rerun the script to make new fixtures.

## Licence

MIT. See [LICENSE](LICENSE).
