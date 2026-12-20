#!/usr/bin/env bash
# Forbid opaque blobs, private reports and disguised binaries in every path.
# CI is a backstop, not a substitute for checking the staged diff before push.
set -euo pipefail
while IFS= read -r -d '' file; do
  case "${file,,}" in
    *.candidate.json|private/*|store/*|dist/*) echo 'Private or generated file tracked' >&2; exit 1 ;;
    *.go|*.mod|*.sum|*.md|*.sh|*.yml|*.yaml|*.json|*.jsonl|*.txt|*.pub|*/license|license|.gitignore|.gitattributes|.github/codeowners|makefile) ;;
    *) echo 'Unexpected file type; only approved source text is allowed' >&2; exit 1 ;;
  esac
  if [[ ! -f $file || -L $file ]] ||
      ! iconv -f UTF-8 -t UTF-8 "$file" >/dev/null ||
      { [[ -s $file ]] && ! LC_ALL=C grep -Iq '^' -- "$file"; }; then
    echo 'Non-text file or symlink tracked' >&2
    exit 1
  fi
done < <(git ls-files -z)
