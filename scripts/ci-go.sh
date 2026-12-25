#!/usr/bin/env bash
# Puts the Go version that go.mod names on the PATH of a GitHub Actions job, checked against the job's GO_SHA256_AMD64 or
# GO_SHA256_ARM64. A new version is a change of go.mod and of those two, in both workflows.
set -euo pipefail
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}" "${GO_SHA256_AMD64:?}" "${GO_SHA256_ARM64:?}"
case "$(uname -m)" in
  x86_64) arch=amd64 sum="$GO_SHA256_AMD64" ;;
  aarch64) arch=arm64 sum="$GO_SHA256_ARM64" ;;
  *) echo "no pinned toolchain for $(uname -m)" >&2; exit 1 ;;
esac
want="$(sed -n 's/^toolchain //p' "$(dirname "$0")/../go.mod")"
test -n "$want"
curl -fsSL -o "$RUNNER_TEMP/go.tgz" "https://go.dev/dl/$want.linux-$arch.tar.gz"
echo "$sum  $RUNNER_TEMP/go.tgz" | sha256sum -c -
tar -C "$RUNNER_TEMP" -xzf "$RUNNER_TEMP/go.tgz"
case "$("$RUNNER_TEMP/go/bin/go" version)" in "go version $want "*) ;; *) echo "not $want" >&2; exit 1 ;; esac
echo "$RUNNER_TEMP/go/bin" >> "$GITHUB_PATH"
