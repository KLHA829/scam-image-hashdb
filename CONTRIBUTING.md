# Contributing

## Submit a lead, not an accusation

Use the public report form for a **first-party advisory** and a rights link.
Never paste chat content, upload images or link to a suspected scam site. For
an authorized public creative, the companion bot can collect a private
`*.candidate.json` locally. Alternatively, build one from a known local file:

```sh
umask 077
bin/hashdb-cli hash /path/to/authorized-file.png |
  jq -c '{label:"reported_scam",image:.}' > /private/path/review.candidate.json
bin/hashdb-cli submit -candidate /private/path/review.candidate.json
```

`submit` is a preview by default. It displays the entire proposed public body,
the destination and a content-specific confirmation code. The second invocation
with `-confirm-public CODE` uses the operator's authenticated `gh` CLI to open
**one public issue**. Never run it for a test, an uncertain sample or a private
image. The confirmation is an accidental-disclosure guard, not authorization.
There is no bot upload daemon or community auto-merge. The only other label is
`benign` for an approved suppression example.

## Maintainer checklist

1. Confirm evidence ties the **actual distributed creative** to a documented
   campaign. A hash submitted by a stranger, an AI verdict or a blocking vote
   is not evidence. Independently reproduce both hashes on approved material.
2. Check rights and inspect the pixels, QR content and metadata locally for
   personal information. Reject private receipts, identifiers, faces, generic
   bank/payment UI, greeting templates, stickers, memes, genuine notices,
   warning screenshots, composites and ambiguous cases as positives.
3. Register a public evidence page and permission basis in `records/sources.json`.
   Register the campaign in `records/campaigns.json`. Use opaque IDs, monotonically
   sorted arrays and the following key order. These are fictional examples, not seeds:

   ```json
   [{"id":"example","evidence":"https://example.org/advisory","rights":"permission","terms":"https://example.org/terms"}]
   ```

   ```json
   [{"id":"illustration","source":"example","category":"investment.stock","first_seen":"2026-01-01","last_seen":"2026-01-02"}]
   ```

   Rights: `permission`, `owned`, `open-license` or `cc0`. The declaration must
   be substantiated. Use HTTPS without query strings, credentials or fragments.
   The closed category lists live in [registry.go](internal/registry/registry.go).
   An allow entry must have a benign category. No free-form description or
   contributor identity is included in the client pack.
4. Run `bin/hashdb-cli propose -candidate FILE -campaign illustration -asset art_01 -variant wa_forwarded -reviewed`.
   `-reviewed` confirms the checklist; it does not make the report trustworthy.
   Insert the emitted line into the indicated shard in increasing SHA-256 order.
   Choose the **actual** variant: `original`, `wa_delivered` or `wa_forwarded`.
   Link variants with the same asset ID. Exact duplicates are errors. The
   separate `feed` tier is reserved for reviewed partner batches.
5. Run `make check`, check the staged diff **before pushing**, and request
   independent review. Never submit originals, keys, local candidates or
   generated release blobs. A passing CI run cannot establish consent or rights.
   Merge data changes separately from changes to validation rules.

### Source discovery, not automatic import

Consult [HKCERT examples](https://www.hkcert.org/blog/beware-of-phishing-campaigns-during-festive-season)
and [copyright](https://www.hkcert.org/copyright), [ADCC notices](https://www.adcc.gov.hk/en-hk/important-notices.html),
[CyberDefender's terms](https://cyberdefender.hk/en-us/disclaimer/) and the
[HKMA alert schema](https://apidocs.hkma.gov.hk/documentation/scam-alert/).
An official warning about a campaign is not a license for its embedded
third-party images. Metadata-only alerts are useful for verification, not
fingerprints. Do not harvest personal chats or scrape images.

## Corrections and maintenance

Use the correction form with a published ID only. To withdraw a record:

```sh
bin/hashdb-cli revoke -scope asset -target art_01 -reason false_positive
```

Review the emitted JSON and append it to `records/tombstones.jsonl` in a PR.
`asset` covers every registered variant of a creative. Use `campaign` for
all its assets. Use `sha256` only for one specific encoding: another variant
can still produce a PDQ match for that same input. Other visually similar
assets may also match. Reasons: `false_positive`, `legal`,
`superseded`, `withdrawn`. These are permanent; check the scope first.
Every affected digest joins the signed cumulative revocation set. Review
similar variants and add independently verified benign suppression examples
when appropriate. Do not relabel an identical digest in place.

Weekly CI reports active, expired, revoked and near-duplicate counts. Expiration
is enforced independently of the schedule. Extending expiry or promoting
`feed` to `curated` requires new evidence and a strictly later `added` date
(the UTC day of review). Revisit rights, operators and the signing procedure at
least quarterly. Preserve the review trail in Git, not unverified `approved_by`
strings. If private data is disclosed, follow [SECURITY.md](SECURITY.md) instead.
