#!/usr/bin/env bash
# Only run after prepare-release.sh, from the protected release environment.
set -euo pipefail
[[ $REVISION =~ ^[1-9][0-9]*$ ]]
notes="Signed control revision $REVISION. Verify with a separately pinned maintainer key."
if [[ $MODE == full ]]; then
  [[ $SNAPSHOT =~ ^[1-9][0-9]*$ ]]
  tag="db-v$SNAPSHOT"
  title="Fingerprint snapshot $SNAPSHOT"
  latest=true
else
  tag="control-r$REVISION"
  title="Image matching control $REVISION"
  latest=false
fi

# The immutable release is also a recovery source if updating the short
# channel alias fails. Never overwrite an existing versioned release.
gh release create "$tag" dist/* --target "$GITHUB_SHA" --title "$title" \
  --latest="$latest" --notes "$notes"
if gh release view control-v1 >/dev/null 2>&1; then
  gh release upload control-v1 dist/revocations.json{,.minisig} --clobber
else
  gh release create control-v1 dist/revocations.json{,.minisig} \
    --target "$GITHUB_SHA" --title 'Current signed revocation channel' \
    --latest=false --notes 'Mutable discovery alias. Check the signature and the monotonic revision.'
fi
