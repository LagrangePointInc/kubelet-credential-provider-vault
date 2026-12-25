#!/usr/bin/env bash
# internal/trade is a copy: the package trade of LagrangePointInc/squawk, until squawk carries it in a version that can be
# imported (internal/trade/COPY says more). The copy is not changed here, and nothing is released while it is there.
#
#   scripts/trade-copy.sh same            the copy is what COPY says it is, or it is gone
#   scripts/trade-copy.sh gone            the copy is gone; the release asks this
set -euo pipefail
cd "$(dirname "$0")/.."
dir=internal/trade
case "${1:-}" in
  same)
    [ -e "$dir" ] || { echo "there is no copy"; exit 0; }
    [ "$(ls -A "$dir" | LC_ALL=C sort | tr '\n' ' ')" = "COPY LICENSE NOTICE trade.go " ] || { echo "$dir does not hold exactly the copy" >&2; exit 1; }
    (cd "$dir" && sed -n 's/^sha256 //p' COPY | sha256sum -c --strict -) ;;
  gone)
    if [ -e "$dir" ] || git grep -q 'kubelet-credential-provider-vault/internal/trade"' -- '*.go'; then
      echo "refused: $dir is a copy of another repository's package. Import that package, delete the copy, then release" >&2
      exit 1
    fi ;;
  *) echo "usage: $0 same|gone" >&2; exit 2 ;;
esac
