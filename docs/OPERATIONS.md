# Publishing and recovery

## Bootstrap

The bot can collect private candidates from zero. **Do not publish test data
or an empty positive database.** Before the first real release:

1. Register authorized source evidence, manually verify a non-personal sample
   and merge the reviewed data PR. Separate code and data review. Enable
   protected `main`, required validation checks on both architectures and
   independent owner review. CODEOWNERS alone is not enforcement.
2. Configure the GitHub `release` environment for `main` only, with a required
   reviewer, no self-approval and `IMAGE_HASH_RELEASE_PUBKEY` set to the
   single base64 public-key line. Use a second authorized maintainer for
   approvals. Do not put a private signing key in GitHub, `.env`, logs or the bot.
3. On an offline signing machine run `minisign -G -p release.pub -s /secure/offline.key`.
   Back up the encrypted key separately. Give operators the **public** key and
   verify its fingerprint through an independent channel. A key downloaded
   alongside an untrusted snapshot is not a trust root.
4. Use the approved `main` commit and the same Go toolchain as the release
   workflow (`go.mod`), with the module cache prefilled before going offline.
   Record the commit, Go version, counts, operator review, control revision,
   snapshot number and exact timestamp. Run `make check` before signing.

## Full release

Use strictly increasing integers. `REVISION` advances for every full or
emergency release; `SNAPSHOT` advances for full releases. Never decrease
`FLOOR`. Use a new empty output directory and an accurate UTC clock.

```sh
SNAPSHOT=1
REVISION=1
FLOOR=1
CREATED=$(date -u +%FT%TZ)
bin/hashdb-cli compile -snapshot "$SNAPSHOT" -revision "$REVISION" \
  -floor "$FLOOR" -at "$CREATED" -out dist
minisign -Sm dist/manifest.json dist/revocations.json -s /secure/offline.key
bin/hashdb-cli verify -source dist -key release.pub
```

Review the manifest and file digests before signing. Take **only the two
detached signature files** to the publishing machine. For each, use
`base64 < FILE.minisig | tr -d '\n'` as the corresponding signature input.
Dispatch **Publish signed fingerprint data** with `mode=full`, the exact
values used above and both signatures. It rebuilds from `main`, verifies
signatures and data, then creates `db-vN` and refreshes the mutable
`control-v1` alias. Right before any write, `check-publication` verifies the
highest numbered full and standalone control releases and checks that the
alias agrees with the newest signed control. Only the first full release
can start with empty history. Preserve **all** published tags and releases.
Expired signatures are checked as version history, not used for matching.
The workflow rejects reused versions, backwards timestamps, a lower floor,
or missing withdrawals. If the checkout or bytes have changed, stop and review;
never just re-sign an unexpected result. Never mark CLI releases as Latest:
Latest is reserved for the full database.

## Operator installation

Set `KEY` to a separately verified public key file and `STORE` to a private,
dedicated directory. Run these only **after** the first signed release:

```sh
BASE=https://github.com/KLHA829/scam-image-hashdb/releases
bin/hashdb-cli sync -key "$KEY" -store "$STORE" \
  -source "$BASE/latest/download" -control "$BASE/download/control-v1"
bin/hashdb-cli sync -key "$KEY" -store "$STORE" \
  -control-only -source "$BASE/download/control-v1"
bin/hashdb-cli match -key "$KEY" -store "$STORE" /path/to/authorized-image.jpg
```

Use an independent scheduler for daily full sync and six-hour control sync,
staggering the jobs. For a disconnected machine use a verified release
directory as `-source` and supply current control separately. `sync`, not
`match` or `export`, makes requests. Refresh both documents before day 30,
even when no new data has arrived. Monitor exit status and actual installed
versions. Missing, expired or untrusted state means **unavailable**, not safe.
Do not replace a failed verification with an unsigned JSON list.

## Revoke, disable, recover

1. For a mistake add a reviewed tombstone following [CONTRIBUTING](../CONTRIBUTING.md).
   Target review within 24 hours and a signed control publication within 4
   hours after merge. These are operational goals, not guaranteed delivery.
2. For urgent shutdown, no database rebuild is needed. Increase `REVISION`,
   set a fresh `CREATED`, and run:

   ```sh
   bin/hashdb-cli control -revision "$REVISION" -floor "$FLOOR" \
     -at "$CREATED" -disable -out emergency
   minisign -Sm emergency/revocations.json -s /secure/offline.key
   ```

   Dispatch `mode=disable` with the signed control only. For a normal
   withdrawal without shutdown omit `-disable`, use `mode=control`. These
   produce `control-rN` and update `control-v1`. A client already offline
   cannot receive this until its next successful sync.
3. If alias upload failed or immutable-release settings prevent replacement,
   distribute the **versioned** control URL to operators directly and repair
   the alias from those exact signed assets. A mismatched pair fails closed;
   retry after the alias is consistent. Never silently skip a failed update.
4. To recover publish a newer reviewed **full** snapshot and revision with all
   withdrawals preserved and **`FLOOR` equal to the new `SNAPSHOT`**. A
   control-only update cannot restore matching. After the recovery is
   published, run the full `sync` command; until the replacement verifies and
   installs, clients that received the shutdown stay disabled, even on a
   failed download. Do not roll versions back. Key compromise requires
   a new trust root and manual migration, not trust in a notice signed only
   by the old key. If a sync process was killed, confirm no updater is alive
   before removing an abandoned `.sync-lock` directory. Restore corrupt
   state from a trusted backup instead of deleting high-water marks.
5. Stop the bot's shadow mode independently by unsetting `IMAGE_HASH_MODE`
   and restarting the bot and external bridge if applicable. Disable collection
   separately with `IMAGE_HASH_COLLECT=0`. Existing local candidates remain
   under operator control.
