#!/usr/bin/env bash
# The reviewer's rebuild: builds a release again from its commit and says, for each file, whether the release's is equal to it.
#
#   scripts/release-check.sh COMMIT FOLDER
#
# FOLDER holds the release's files as they were downloaded, and nothing else. Exit code: 0, all equal; 1, something is not,
# or is missing, or is there and should not be; 2, nothing could be compared. Needs what scripts/release-build.sh needs.
#
# It does not ask GitHub which commit the tag names. The release's own text has the command for that.
set -euo pipefail
[ $# = 2 ] || { echo "usage: $0 COMMIT FOLDER" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
given="$(cd "$2" && pwd)" || exit 2
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$root/scripts/release-build.sh" "$1" "$tmp/rebuilt" || { echo "the rebuild failed: nothing was compared" >&2; exit 2; }
echo
bad=0
while read -r f; do
  if [ ! -f "$given/$f" ]; then echo "MISSING    $f"; bad=1
  elif [ ! -f "$tmp/rebuilt/$f" ]; then echo "TOO MANY   $f"; bad=1
  elif cmp -s "$given/$f" "$tmp/rebuilt/$f"; then echo "equal      $f"
  else echo "NOT EQUAL  $f"; bad=1; fi
done < <({ ls -A "$given"; ls -A "$tmp/rebuilt"; } | LC_ALL=C sort -u)
[ "$bad" = 0 ] && echo "ALL EQUAL"
exit "$bad"
