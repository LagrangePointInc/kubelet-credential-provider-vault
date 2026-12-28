#!/usr/bin/env bash
# Tries scripts/release-draft.sh against a stand-in for GitHub: a program named gh, first on the PATH, that keeps releases in
# a folder and does what a case tells it to. Nothing here reaches GitHub. Needs jq.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
top="$(mktemp -d)"
trap 'rm -rf "$top"' EXIT
good=1111111111111111111111111111111111111111 other=2222222222222222222222222222222222222222
mkdir "$top/bin"
cat > "$top/bin/gh" <<'GH'
#!/usr/bin/env bash
# Its state is in $GH_WORLD: releases/<id> (tag, then body), target (what the release was made with), assets, calls, and
# tag: what the tag names, one line for each read; the last one stays; "gone" is no tag.
# A release for a tag that is not there makes that tag, at the release's target, or without one at the default branch, whose
# commit is in branch. GitHub's reference says so and does not say when a draft does it: here at once, the worst case, or
# with the file tag-when-published not before the draft is published. after-make is what becomes of the tag right after.
set -uo pipefail
cd "$GH_WORLD"
echo "$*" >> calls
[ "$1" = api ] || { echo "stand-in: $*" >&2; exit 9; }
shift
method=GET url="" jq="" input="" tag="" body="" draft="" target=""
while [ $# -gt 0 ]; do
  case "$1" in
    -X) method="$2"; shift 2 ;;
    --jq) jq="$2"; shift 2 ;;
    --input) input="$2"; shift 2 ;;
    -H) shift 2 ;;
    --paginate) shift ;;
    -f|-F) case "$2" in tag_name=*) tag="${2#*=}" ;; body=*) body="${2#*=}" ;; draft=*) draft="${2#*=}" ;; target_commitish=*) target="${2#*=}" ;; esac; shift 2 ;;
    *) url="$1"; shift ;;
  esac
done
fails() { [ -e "fail-$1" ] && { echo "stand-in: HTTP 500 ($1)" >&2; exit 1; }; return 0; }
make_tag() { if [ "$(head -1 tag)" = gone ]; then echo "commit $(cat target)" > tag; fi; }
case "$method $url" in
  "GET repos/o/r/git/ref/tags/$TAG")
    fails tag
    line="$(head -1 tag)"
    if [ "$(wc -l < tag)" -gt 1 ]; then sed -i 1d tag; fi
    [ "$line" != gone ] || { echo "stand-in: HTTP 404" >&2; exit 1; }
    jq -n --arg t "${line% *}" --arg s "${line#* }" '{object: {type: $t, sha: $s}}' | jq -r "$jq" ;;
  "GET repos/o/r/git/tags/"*)
    jq -n --arg s "$(cat annotated)" '{object: {type: "commit", sha: $s}}' | jq -r "$jq" ;;
  "GET repos/o/r/releases?per_page=100")
    fails list
    for f in releases/*; do [ -e "$f" ] || continue; jq -n --argjson id "${f#*/}" --arg t "$(head -1 "$f")" --arg b "$(tail -n +2 "$f")" '{id: $id, tag_name: $t, body: $b}'; done | jq -s . | jq -r "$jq" ;;
  "POST repos/o/r/releases")
    fails make
    [ "$draft" = true ] || { echo "stand-in: NOT A DRAFT" >&2; touch published; }
    printf '%s\n%s\n' "$tag" "$body" > releases/77
    echo "${target:-$(cat branch)}" > target
    [ -e tag-when-published ] || make_tag
    [ ! -e after-make ] || cp after-make tag
    [ ! -e lost-answer ] || { echo '<html>502'; exit 0; }
    echo '{"id": 77}' ;;
  "POST https://uploads.github.com/repos/o/r/releases/77/assets?name="*)
    name="${url##*name=}"
    if [ -e fail-upload ] && [ "$name" = "$(cat fail-upload)" ]; then echo "stand-in: HTTP 500 (upload)" >&2; exit 1; fi
    if [ -e slow-upload ]; then kill -TERM "$PPID"; exec sleep 30; fi
    size="$(stat -c %s "$OLDPWD/$input")"
    [ ! -e short-upload ] || size=1
    echo "$name" >> assets
    jq -n --arg n "$name" --argjson s "$size" '{name: $n, state: "uploaded", size: $s}' | jq -r "$jq" ;;
  "PATCH repos/o/r/releases/77")   # a person publishes the draft
    make_tag ;;
  "DELETE repos/o/r/releases/"*)
    fails delete
    rm "releases/${url##*/}" ;;
  *) echo "stand-in: does not know $method $url" >&2; exit 9 ;;
esac
GH
chmod +x "$top/bin/gh"

bad=0 n=0
# try WHAT WANTED-EXIT WANTED-RELEASES WANTED-TEXT SETUP: SETUP runs in the stand-in's folder.
try() {
  local what="$1" want="$2" releases="$3" text="$4" setup="$5" w="$top/$((++n))" rc=0 out left
  mkdir -p "$w/world/releases" "$w/files"
  echo "commit $good" > "$w/world/tag"
  echo "$other" > "$w/world/branch"
  for a in arm64 amd64; do echo "$a" > "$w/files/kubelet-credential-provider-vault_linux_$a"; done
  echo sums > "$w/files/SHA256SUMS"
  (cd "$w/world" && eval "$setup")
  out="$(PATH="$top/bin:$PATH" GH_WORLD="$w/world" GH_TOKEN=none TAG="${tag-v0.1.0}" GH_REPO=o/r GITHUB_SHA="$good" GITHUB_SERVER_URL=https://github.invalid \
    GITHUB_RUN_ID=5 GITHUB_RUN_ATTEMPT=1 "$here/release-draft.sh" "$w/files" 2>&1)" || rc=$?
  left="$(cd "$w/world/releases" && echo *)"
  if [ "$rc" != "$want" ] || [ "$left" != "$releases" ] || [[ "$out" != *"$text"* ]] || [ -e "$w/world/published" ]; then
    echo "FAILED  $what: exit $rc, want $want; releases left: $left, want $releases; its text:"
    printf '%s\n' "$out" | sed 's/^/    /'
    bad=1
  else
    echo "passed  $what"
  fi
  world="$w/world"
}
tag_is() { if [ "$(tail -1 "$world/tag")" != "$1" ]; then echo "FAILED  the tag is left as: $(tail -1 "$world/tag"), want $1"; bad=1; fi; }
publish() { GH_WORLD="$world" TAG=v0.1.0 "$top/bin/gh" api -X PATCH repos/o/r/releases/77 -F draft=false; }
no_draft_made() { if grep -q -- '-X POST' "$world/calls" 2>/dev/null; then echo "FAILED  it wrote to GitHub all the same"; bad=1; fi; }

try "a draft with its three files" 0 77 "is built from $good" :
[ "$(LC_ALL=C sort "$world/assets")" = "$(ls "$world/../files" | LC_ALL=C sort)" ] || { echo "FAILED  not the three files"; bad=1; }
grep -q "Built from commit $good" "$world/releases/77" && grep -q "= $good && echo same" "$world/releases/77" || { echo "FAILED  the draft's text"; bad=1; }
try "a tag with a text of its own" 0 77 "is built from $good" "echo 'tag 33' > tag; echo $good > annotated"
try "another tag's release stays" 0 "12 77" "is built from $good" "echo v0.0.9 > releases/12"

try "the tag had moved before" 1 "*" "no draft made" "echo 'commit $other' > tag"; no_draft_made
try "the tag was gone before" 1 "*" "" "echo gone > tag"; no_draft_made
try "the tag moved while the draft was made" 1 "*" "names $other after the draft was made" "echo 'commit $other' >> tag"
try "the tag went before the draft, and GitHub made it again with the draft" 0 77 "is built from $good" "echo gone >> tag"; tag_is "commit $good"
try "the same, of a tag with a text of its own" 1 "*" "was deleted and made again" "echo 'tag 33' > tag; echo $good > annotated; echo gone >> tag"; tag_is "commit $good"
grep -q -- "-X DELETE .*tags" "$world/calls" && { echo "FAILED  it deleted a tag"; bad=1; }
try "the tag went before the draft, and GitHub makes none for a draft" 1 "*" "deleted the draft this run made" "echo gone >> tag; touch tag-when-published"; tag_is gone
try "the tag went after the draft was made" 1 "*" "deleted the draft this run made" "echo gone > after-make"; tag_is gone
try "the tag goes before the draft is published" 0 77 "run it once more" "touch tag-when-published"; echo gone > "$world/tag"; publish; tag_is "commit $good"
try "a release has the tag already" 1 12 "exists already (id 12)" "echo v0.1.0 > releases/12"; no_draft_made
try "the releases cannot be listed" 1 "*" "" "touch fail-list"; no_draft_made
try "GitHub refuses the draft" 1 "*" "gave no release ID" "touch fail-make"
try "GitHub's answer is lost" 1 77 "release ID 77 carries this run's address" "touch lost-answer"
try "an upload fails" 1 "*" "deleted the draft this run made" "echo SHA256SUMS > fail-upload"
try "an upload fails, another release stays" 1 12 "deleted the draft this run made" "echo SHA256SUMS > fail-upload; echo v0.0.9 > releases/12"
try "an upload is not whole" 1 "*" "deleted the draft this run made" "touch short-upload"
try "an upload fails, and so does the deletion" 1 77 "was not deleted. Remove it with" "echo SHA256SUMS > fail-upload; touch fail-delete"
try "the run is canceled in an upload" 143 "*" "deleted the draft this run made" "touch slow-upload"
try "a file is missing" 1 "*" "does not hold exactly" "rm ../files/SHA256SUMS"; no_draft_made
try "a file too many" 1 "*" "does not hold exactly" "touch ../files/install.sh"; no_draft_made
tag='v1"x'; try "a tag of another form" 1 "*" "the tag is not" :; no_draft_made
unset tag

[ "$bad" = 0 ] && echo "all $n cases passed"
exit "$bad"
