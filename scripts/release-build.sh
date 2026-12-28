#!/usr/bin/env bash
# Builds a release's files from a commit. The checks, the release job and the reviewer's rebuild all run this.
#
#   scripts/release-build.sh COMMIT FOLDER
#
# FOLDER must not exist yet. It then holds the program for each architecture and SHA256SUMS.
#
# What is built is the commit, not the working folder, with the Go version that the commit's go.mod names: that version must
# be the one on the PATH. The modules are checked against go.sum. No path, time, tag or name of this machine is in the files,
# so any machine makes the same bytes. Needs git, tar and Go, on Linux.
set -euo pipefail
[ $# = 2 ] || { echo "usage: $0 COMMIT FOLDER" >&2; exit 2; }
out="$2"
# Before Git is asked anything: a GIT_DIR of the caller's, or the like, would name another repository's commit.
unset ${!GIT_@}
root="$(cd "$(dirname "$0")/.." && pwd)"
commit="$(git -C "$root" rev-parse --verify --quiet "$1^{commit}")" || { echo "no such commit here: $1" >&2; exit 2; }
objects="$(git -C "$root" rev-parse --path-format=absolute --git-path objects)"
mkdir "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/source"

# The commit is read through an empty repository of its own that borrows this one's objects, without the caller's environment.
# So nothing set on this machine has a say: no info/attributes, which could leave a file out, no setting, no replaced commit.
clean_git() {
  env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1 \
    git --git-dir="$work/git" "$@"
}
clean_git init -q --bare --template=
mkdir -p "$work/git/objects/info"
printf '%s\n' "$objects" > "$work/git/objects/info/alternates"
echo "commit $commit"
clean_git archive --format=tar "$commit" | tar -xf - -C "$work/source"

cd "$work/source"
want="$(sed -n 's/^toolchain //p' go.mod)"
# Go is run with these settings and no other of the caller's: GOFLAGS, GOEXPERIMENT, GOAMD64 and the like change the bytes.
go_clean() {
  env -i PATH="$PATH" HOME="${HOME:-/tmp}" GOENV=off GOWORK=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=0 \
    ${GOMODCACHE:+"GOMODCACHE=$GOMODCACHE"} ${GOPROXY:+"GOPROXY=$GOPROXY"} ${HTTPS_PROXY:+"HTTPS_PROXY=$HTTPS_PROXY"} ${SSL_CERT_FILE:+"SSL_CERT_FILE=$SSL_CERT_FILE"} \
    "$@"
}
case "$(go_clean go version)" in
  "go version $want "*) ;;
  *) echo "the commit is built with $want, and here is: $(go_clean go version)" >&2; exit 2 ;;
esac
go_clean go mod download
go_clean go mod verify
for arch in amd64 arm64; do
  go_clean env GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$out/kubelet-credential-provider-vault_linux_$arch" .
done
cd "$out"
chmod 0755 kubelet-credential-provider-vault_linux_*
sha256sum kubelet-credential-provider-vault_linux_* > SHA256SUMS
cat SHA256SUMS
