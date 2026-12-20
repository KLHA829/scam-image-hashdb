# Version 1 contracts

## From pixels to records

`sha256+pdq256-v1/canonical-v1` identifies the raw-file SHA-256 and the
original-orientation PDQ CLI profile. Reject unknown versions. SHA-256 is
computed on bytes **before** any pixel changes. PDQ uses all oriented pixels,
never an embedded thumbnail, a cropped UI, a decoded QR value or OCR.

`canonical-v1` accepts one JPEG, PNG or WebP frame with 8-bit RGB or grayscale
and optional straight alpha. It bounds encoded data to 5 MiB, metadata to
256 KiB, both edges to 160–4096 pixels and the frame to 16,777,216 pixels.
It applies JPEG EXIF orientation 1–8, composites alpha over white with
round-to-nearest integer arithmetic, and rejects animations, indexed PNG,
CMYK, ICC profiles and PNG/WebP EXIF. Unsupported input is not a safe verdict.
See the [decoder](../pkg/canonical/decode.go) and [reference vectors](../pkg/pdq/README.md).

`records/{scam,allow}/HH.jsonl` shards use the first two lowercase hex
characters of SHA-256, one compact [record](../schema/record.schema.json) per
line, increasing raw SHA-256 order, LF endings. Each row pairs the hashes for
one encoded variant. `asset` groups variants and `campaign` groups assets.
IDs match `^[a-z][a-z0-9_-]{1,47}$`. Source and campaign arrays are sorted
by ID. Dates are UTC `YYYY-MM-DD`. Expiry is exclusive, at most 365 days
after review for curated entries and 180 for feeds. Suppression entries
require explicit withdrawal. Historical rows stay in Git. The 250,000-row
source limit includes expired and withdrawn records. Revocations take
precedence over expiry. Commit one irreversible `scope,target,reason,date`
tuple per line in `records/tombstones.jsonl`.

The [schemas](../schema) are editor aids. The Go verifier additionally checks
canonical field order, cross-record references, expiry, sharding, uniqueness
and history. Generate rows with `propose`, not an arbitrary JSON serializer.
`hash` can return quality below 50 for evaluation. Such records cannot be
submitted or admitted. Even a well-formed report must be reproduced locally:
validation cannot establish provenance or recompute quality without the image.

## Pack and control channel

`manifest.json` and `revocations.json` use compact JSON with a trailing LF.
Each `.minisig` signs the exact file bytes. Integers use JSON-safe positive
versions, at most 2^53−1. Time is Unix seconds. The algorithm tuple and magic
identify the required reader; readers refuse unknown versions rather than
guess. Both documents expire after 30 days and cannot be future dated.

SHA-256 in the manifest covers **the complete compressed file**. The decoder
accepts one gzip member only, at most 24 MiB compressed, 250,000 rows. Numbers
in the uncompressed payload are unsigned big-endian. Header: `SIHDB001` (8
bytes), snapshot (8), count (4), row size (4). Rows are sorted by raw SHA-256.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 32 | SHA-256 |
| 32 | 32 | PDQ in reference hex byte order |
| 64 | 4 | Nonzero snapshot-local campaign index |
| 68 | 2 | Oriented width |
| 70 | 2 | Oriented height |
| 72 | 1 | 1 curated, 2 feed, 3 suppress |
| 73 | 1 | PDQ quality, 50–100 |
| 74 | 2 | Reserved, must be zero |
| 76 | 4 | Exclusive UTC expiry day since epoch, zero only for suppression |

The hot table costs 8,000,000 bytes per 100,000 rows before gzip, excluding
working buffers. It contains no source URL or personal metadata. The small
`state.json` pointer contains signed documents as base64. Its blob is named
by the verified digest. A versioned, cumulative control list removes rows by
SHA-256 independently of full releases. A raised snapshot floor or a global
disable switch prevents export. Clearing a shutdown requires a full release
whose floor is the new snapshot, not a control-only change. Clearing the
local store erases its rollback history; protect and back it up like other
operational state.

`hashdb-cli export` writes one LF-terminated JSON line with `format`,
`fingerprint`, `snapshot`, `revision`, `count`, `valid_until`, then exactly
`count × 80` bytes (no second header, no gzip). Revoked rows have already
been filtered. **Consumers still enforce per-row expiry and valid_until**,
invalidate on local state changes and reject truncated or trailing data.
This local stream is not an independently signed distribution format.

## Shadow matching order

1. Discard revoked/expired rows. Any active suppression SHA-256 match or
   suppression PDQ distance ≤28 yields `abstain`, even on an exact positive.
2. Raw file equivalence is `exact_verified`. An attachment metadata hint alone
   is never a verified match. Below quality 50 return `low_quality` for PDQ.
3. Compute full 256-bit Hamming distances. Above 24 return `no_match`.
   When the best two different campaigns differ by less than 8, abstain.
4. A distance ≤15 and `max(wq·hr,wr·hq) / min(wq·hr,wr·hq) ≤ 1.10`
   gives `high`; other remaining candidates are `near`. Ties within one
   campaign take the first row in the sorted table. No secondary perceptual hash.
5. At admission, reject positive PDQs within 40 bits of a suppression record;
   report same-campaign near-duplicates at distance ≤8. This is more conservative
   than the runtime matching radius, but not proof against overlap.

`eval` checks 550 seeded synthetic benign illustrations and 12 synthetic
positives with 72 variations (JPEG, resize, crop, padding, region change).
`raw_distance_hits` is a threshold sweep without the guards. `high_or_exact`
uses the full matcher on isolated synthetic positive controls. Low-quality
cases are retained in the denominator and reported separately. The CI
regression gate is **zero observed false positives**, not a population claim.
Before considering any alert, evaluate campaign-disjoint real data by type and
time, report warning forwards separately, and measure Pi latency/RSS under load.
For a proposed two-sided 95% Wilson upper bound below 1/1,000, even zero
errors requires at least 3,838 independent benign examples. Do not infer
ground truth from shadow counters or repeated variants.
