#!/usr/bin/env bash
# Only run after prepare-release.sh, from the protected release environment.
set -euo pipefail
[[ $REVISION =~ ^[1-9][0-9]*$ ]]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$RELEASE_PUBKEY" > "$tmp/key.pub"
mkdir "$tmp/history"

# Do not treat a failed listing or a broken alias as a first publication.
# Tag order and GitHub's Latest label are not version order.
gh api --paginate 'repos/{owner}/{repo}/releases?per_page=100' \
  --jq '.[] | select(.draft == false) | .tag_name' > "$tmp/tags"
db=$(sed -nE '/^db-v[1-9][0-9]*$/p' "$tmp/tags" | sort -V | tail -1)
control=$(sed -nE '/^control-r[1-9][0-9]*$/p' "$tmp/tags" | sort -V | tail -1)
alias_tag=$(sed -n '/^control-v1$/p' "$tmp/tags")
for prior in "$db" "$control" "$alias_tag"; do
  [[ -n $prior ]] || continue
  patterns=(-p revocations.json -p revocations.json.minisig)
  if [[ $prior == db-v* ]]; then
    patterns+=(-p manifest.json -p manifest.json.minisig)
  fi
  mkdir "$tmp/history/$prior"
  gh release download "$prior" "${patterns[@]}" -D "$tmp/history/$prior"
done

args=(-key "$tmp/key.pub" -source dist -history "$tmp/history" -revision "$REVISION")
assets=(dist/revocations.json{,.minisig})
notes="Signed control revision $REVISION. Verify with a separately pinned maintainer key."
if [[ $MODE == full ]]; then
  [[ $SNAPSHOT =~ ^[1-9][0-9]*$ ]]
  args+=(-snapshot "$SNAPSHOT")
  assets+=(dist/manifest.json{,.minisig} "dist/hashdb-v$SNAPSHOT.bin.gz")
  tag="db-v$SNAPSHOT"
  title="Fingerprint snapshot $SNAPSHOT"
  latest=true
else
  [[ $MODE == control || $MODE == disable ]]
  if [[ $MODE == disable ]]; then args+=(-disable); fi
  tag="control-r$REVISION"
  title="Image matching control $REVISION"
  latest=false
fi

bin/hashdb-cli check-publication "${args[@]}"

# The immutable release is also a recovery source if updating the short
# channel alias fails. Never overwrite an existing versioned release.
gh release create "$tag" "${assets[@]}" --target "$GITHUB_SHA" --title "$title" \
  --latest="$latest" --notes "$notes"
if [[ -n $alias_tag ]]; then
  gh release upload control-v1 dist/revocations.json{,.minisig} --clobber
else
  gh release create control-v1 dist/revocations.json{,.minisig} \
    --target "$GITHUB_SHA" --title 'Current signed revocation channel' \
    --latest=false --notes 'Mutable discovery alias. Check the signature and the monotonic revision.'
fi
