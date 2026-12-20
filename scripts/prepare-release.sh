#!/usr/bin/env bash
# Rebuild from a reviewed checkout. Only public keys and detached signatures
# enter the release job. The corresponding signing key stays offline.
set -euo pipefail
[[ $REVISION =~ ^[1-9][0-9]*$ && $FLOOR =~ ^[1-9][0-9]*$ ]]
args=(-revision "$REVISION" -floor "$FLOOR" -at "$CREATED" -out dist)
case "$MODE" in
  full)
    [[ $SNAPSHOT =~ ^[1-9][0-9]*$ ]]
    bin/hashdb-cli eval
    bin/hashdb-cli compile "${args[@]}" -snapshot "$SNAPSHOT"
    printf '%s' "$MANIFEST_SIGNATURE" | base64 -d > dist/manifest.json.minisig
    ;;
  control) bin/hashdb-cli control "${args[@]}" ;;
  disable) bin/hashdb-cli control "${args[@]}" -disable ;;
  *) exit 2 ;;
esac
printf '%s' "$CONTROL_SIGNATURE" | base64 -d > dist/revocations.json.minisig
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$RELEASE_PUBKEY" > "$tmp/key.pub"
bin/hashdb-cli sync -control-only -source dist -key "$tmp/key.pub" -store "$tmp/store"
if [[ $MODE == full ]]; then
  bin/hashdb-cli verify -source dist -key "$tmp/key.pub"
fi
