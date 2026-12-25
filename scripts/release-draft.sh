#!/usr/bin/env bash
# Makes one draft release on GitHub from the files that scripts/release-build.sh made. Only the release job runs it.
#
#   TAG=... GH_TOKEN=... scripts/release-draft.sh FOLDER      with the variables GitHub Actions sets
#
# It publishes nothing and changes no release but the one it made. The draft's text names the commit that this run tested
# and built, from the moment the draft exists, with the command that compares the tag with it. The two reads of the tag
# stop early on a tag that has already moved; they do not hold it still: a tag can move at any time unless a rule of the
# repository forbids it, so that command is run before the draft is published.
#
# The draft is made first and known from then on by the ID GitHub returned. Any way out before the last line deletes that ID
# and nothing else, never a release by its tag, and never a tag; a runner that is lost or killed outright cannot. No older release may hold
# the tag, so one run leaves one draft to choose from.
#
# GitHub makes the tag of a release when it is not there, and has no way to forbid that. So the release names the tested
# commit as its target: a tag deleted after the first read can come back, with the draft or when it is published, but on
# that commit and no other. If it had a text of its own, the second read sees that it is not the same tag. If not, a tag that
# came back looks like the one that went. GitHub refuses the draft if the commit's workflow files are not those of the
# default branch: then nothing is made.
set -euo pipefail
[ $# = 1 ] || { echo "usage: $0 FOLDER" >&2; exit 2; }
cd "$1"
: "${TAG:?}" "${GH_REPO:?}" "${GITHUB_SHA:?}" "${GITHUB_SERVER_URL:?}" "${GITHUB_RUN_ID:?}" "${GITHUB_RUN_ATTEMPT:?}"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "the tag is not v<major>.<minor>.<patch>[-<suffix>]: $TAG"; exit 1; }

files=()
for arch in arm64 amd64; do
  files+=("kubelet-credential-provider-vault_linux_$arch")
done
files+=(SHA256SUMS)
if [ "$(printf '%s\n' "${files[@]}" | LC_ALL=C sort)" != "$(ls -A | LC_ALL=C sort)" ]; then
  echo "the folder does not hold exactly a release's files:"
  ls -A
  exit 1
fi

# The commit the remote tag names, peeled through annotated tags, and the object the tag itself is.
tag_commit() {
  local obj n first=""
  obj="$(gh api "repos/$GH_REPO/git/ref/tags/$TAG" --jq '.object.type + " " + .object.sha')" || return 1
  first="${obj#* }"
  for n in 1 2 3 4 5; do
    case "$obj" in
      "commit "*) printf '%s %s\n' "${obj#commit }" "$first"; return 0 ;;
      "tag "*) obj="$(gh api "repos/$GH_REPO/git/tags/${obj#tag }" --jq '.object.type + " " + .object.sha')" || return 1 ;;
      *) break ;;
    esac
  done
  echo "tag $TAG does not lead to a commit: $obj" >&2
  return 1
}

held="$(gh api --paginate "repos/$GH_REPO/releases?per_page=100" --jq ".[] | select(.tag_name == \"$TAG\") | .id")"
if [ -n "$held" ]; then
  echo "a release for $TAG exists already (id $held): delete it by hand before running this again"
  exit 1
fi
before="$(tag_commit)"
if [ "${before% *}" != "$GITHUB_SHA" ]; then
  echo "$TAG names ${before% *}, this run tested and built $GITHUB_SHA: no draft made"
  exit 1
fi
run="$GITHUB_SERVER_URL/$GH_REPO/actions/runs/$GITHUB_RUN_ID attempt $GITHUB_RUN_ATTEMPT"
check="test \"\$(gh api repos/$GH_REPO/commits/tags/$TAG --jq .sha)\" = $GITHUB_SHA && echo same || echo different"
body="$(printf '%s\n' "Built from commit $GITHUB_SHA" "" \
  "Before publishing, run this. It must print \`same\`; on anything else do not publish:" "" \
  "    $check" "" \
  "After publishing, run it once more. On anything but \`same\`, delete the release and look at the tag." "" \
  "Then build it again in a checkout of the repository, with these files downloaded to a folder of their own. It must end with \`ALL EQUAL\`:" "" \
  "    scripts/release-check.sh $GITHUB_SHA <folder>" "" \
  "And ask GitHub for its own record of the build of each program:" "" \
  "    gh attestation verify <file> --repo $GH_REPO --signer-workflow $GH_REPO/.github/workflows/release.yaml --source-digest $GITHUB_SHA" "" "Made by $run.")"

asked="" answer="" id="" upload="" said="$(mktemp)"
read_id() { printf '%s' "$answer" | jq -r '.id | numbers' 2>/dev/null | grep -Ex '[0-9]+' || true; }
clean_up() {
  local rc=$? ids="" one
  trap - EXIT
  trap '' HUP INT TERM
  rm -f "$said"
  if [ -z "$asked" ]; then exit "$rc"; fi
  if [ "$rc" -eq 0 ]; then rc=1; fi
  if [ -n "$upload" ]; then kill "$upload" 2>/dev/null || true; fi
  if [ -z "$id" ]; then id="$(read_id)"; fi
  if [ -n "$id" ]; then
    if timeout 60 gh api -X DELETE "repos/$GH_REPO/releases/$id"; then
      echo "deleted the draft this run made, release ID $id"
    else
      echo "the draft this run made, release ID $id, was not deleted. Remove it with:"
      echo "gh api -X DELETE repos/$GH_REPO/releases/$id"
    fi
    exit "$rc"
  fi
  echo "GitHub's answer to making the draft gave no release ID, so a draft may exist: ${answer:0:300}"
  ids="$(timeout 60 gh api --paginate "repos/$GH_REPO/releases?per_page=100" \
    --jq ".[] | select((.body // \"\") | contains(\"Made by $run.\")) | .id")" || ids=""
  for one in $ids; do
    echo "release ID $one carries this run's address. Remove it with:"
    echo "gh api -X DELETE repos/$GH_REPO/releases/$one"
  done
  if [ -z "$ids" ]; then
    echo "none carrying this run's address could be listed now. Look again with:"
    echo "gh api --paginate repos/$GH_REPO/releases --jq '.[] | select(.draft) | [.id, .tag_name, .body]'"
  fi
  exit "$rc"
}
trap clean_up EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

asked=1
answer="$(timeout 60 gh api -X POST "repos/$GH_REPO/releases" \
  -f tag_name="$TAG" -f target_commitish="$GITHUB_SHA" -f name="$TAG" -F draft=true -f body="$body")"
id="$(read_id)"
if [ -z "$id" ]; then exit 1; fi
echo "made the draft, release ID $id"
# In the background and waited for, so a cancelled run cleans up at once.
for f in "${files[@]}"; do
  gh api -X POST "https://uploads.github.com/repos/$GH_REPO/releases/$id/assets?name=$f" \
    -H "Content-Type: application/octet-stream" --input "$f" --jq '.name + " " + .state + " " + (.size | tostring)' > "$said" &
  upload=$!
  wait "$upload"
  upload=""
  cat "$said"
  if [ "$(cat "$said")" != "$f uploaded $(stat -c %s "$f")" ]; then echo "GitHub does not say that it holds $f whole"; exit 1; fi
done
after="$(tag_commit)" || after="no commit that could be read -"
if [ "${after% *}" != "$GITHUB_SHA" ]; then
  echo "$TAG names ${after% *} after the draft was made, this run tested and built $GITHUB_SHA"
  exit 1
fi
if [ "$after" != "$before" ]; then
  echo "$TAG was deleted and made again while the draft was made, by someone or by GitHub with the draft. It is left as it is: look at it"
  exit 1
fi
echo "the draft, release ID $id, is built from $GITHUB_SHA. Before publishing it, run this; it must print same. After publishing, run it once more:"
echo "$check"
trap - EXIT HUP INT TERM
rm -f "$said"
