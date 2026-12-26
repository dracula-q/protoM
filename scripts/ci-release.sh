#!/bin/bash
# CI release helper for dracula-q/protoM.
#
#   bash scripts/ci-release.sh resolve <sha>
#   bash scripts/ci-release.sh verify-build <dir>
#   bash scripts/ci-release.sh publish <tag> <sha> <branch> <dir>
#
# `resolve` reuses an existing v0.1.<patch> tag pointing at <sha>; otherwise it
# allocates v0.1.<max patch + 1> from existing v0.1.* tags. Older v1.0 tags and
# releases are never modified. Publication uses a draft release, verifies every
# uploaded asset, checks that <branch> still points at <sha>, and only then
# publishes and marks the release as latest.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG_RE='^v0\.1\.([0-9]+)$'
ASSETS=(
  protom-relay-linux-amd64.tar.gz
  protom-relay-linux-arm64.tar.gz
  protom-server-linux-amd64.tar.gz
  protom-server-linux-arm64.tar.gz
  protom-vps.tar.gz
)
MANIFEST=SHA256SUMS

TMP_DIR=""
cleanup_tmp() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf -- "$TMP_DIR"
  fi
  TMP_DIR=""
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 130' INT TERM HUP

die() { echo "ci-release: $*" >&2; exit 1; }

usage() {
  echo "usage: ci-release.sh resolve <sha> | verify-build <dir> | publish <tag> <sha> <branch> <dir>" >&2
  exit 2
}

validate_repo() {
  [ -n "${GITHUB_REPOSITORY:-}" ] || die "GITHUB_REPOSITORY is required"
  [[ $GITHUB_REPOSITORY =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] ||
    die "invalid GITHUB_REPOSITORY: $GITHUB_REPOSITORY"
}

cmd_resolve() {
  [ $# -eq 1 ] || usage
  local sha=$1
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || die "invalid commit SHA: $sha"
  git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1 || die "$ROOT is not a git checkout"
  local commit
  commit=$(git -C "$ROOT" rev-parse --verify "${sha}^{commit}") ||
    die "commit not found in checkout: $sha"

  local best_tag="" best_num=-1
  local tag p ref_commit
  while IFS= read -r tag; do
    [ -n "$tag" ] || continue
    [[ $tag =~ $TAG_RE ]] || continue
    p=$((10#${BASH_REMATCH[1]}))
    ref_commit=$(git -C "$ROOT" rev-parse -q --verify "refs/tags/$tag^{commit}" 2>/dev/null || true)
    [ -n "$ref_commit" ] || continue
    if [ "$ref_commit" = "$commit" ] && [ "$p" -gt "$best_num" ]; then
      best_tag=$tag
      best_num=$p
    fi
  done < <(git -C "$ROOT" tag --list 'v0.1.*' 2>/dev/null || true)

  if [ -n "$best_tag" ]; then
    printf '%s\n' "$best_tag"
    return 0
  fi

  local max=-1
  while IFS= read -r tag; do
    [ -n "$tag" ] || continue
    [[ $tag =~ $TAG_RE ]] || continue
    p=$((10#${BASH_REMATCH[1]}))
    if [ "$p" -gt "$max" ]; then max=$p; fi
  done < <(git -C "$ROOT" tag --list 'v0.1.*' 2>/dev/null || true)

  printf 'v0.1.%d\n' "$((max + 1))"
}

verify_build() {
  local dir=$1
  [ -d "$dir" ] || die "build directory not found: $dir"
  local path name
  local names=()
  shopt -s nullglob dotglob
  local entries=("$dir"/*)
  shopt -u nullglob dotglob
  for path in "${entries[@]}"; do
    name=$(basename "$path")
    [ -f "$path" ] || die "unexpected non-file entry in build directory: $name"
    [ -s "$path" ] || die "empty build artifact: $name"
    names+=("$name")
  done

  local expected actual
  expected=$(printf '%s\n' "${ASSETS[@]}" "$MANIFEST" | LC_ALL=C sort)
  actual=$(printf '%s\n' "${names[@]}" | LC_ALL=C sort)
  [ "$expected" = "$actual" ] ||
    die "unexpected build file set in $dir (expected 5 archives + $MANIFEST)"

  python3 - "$dir/$MANIFEST" "${ASSETS[@]}" <<'PY'
import re
import sys

manifest, *expected = sys.argv[1:]
names = []
with open(manifest, encoding="utf-8") as f:
    for line in f.read().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise SystemExit(f"malformed SHA256SUMS line: {line!r}")
        name = m.group(2)
        if name not in expected or name in names:
            raise SystemExit(f"unexpected or duplicate SHA256SUMS entry: {name}")
        names.append(name)
if set(names) != set(expected) or len(names) != len(expected):
    raise SystemExit("SHA256SUMS does not cover exactly the 5 release archives")
PY

  (cd "$dir" && sha256sum -c --strict "$MANIFEST" >/dev/null) ||
    die "SHA256SUMS verification failed in $dir"
}

branch_tip() {
  local repo=$1 branch=$2
  [[ $branch =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid branch name: $branch"
  local tip
  tip=$(gh api "repos/$repo/commits/$branch" --jq .sha) ||
    die "failed to read tip of $branch"
  [[ $tip =~ ^[0-9a-f]{40}$ ]] || die "invalid branch tip returned for $branch"
  printf '%s\n' "$tip"
}

assets_match() {
  python3 - "$@" <<'PY'
import hashlib
import json
import os
import sys

release_path, directory, *names = sys.argv[1:]
with open(release_path, encoding="utf-8") as f:
    release = json.load(f)
assets = release.get("assets") or []
by_name = {}
for asset in assets:
    name = asset.get("name")
    if name in by_name:
        raise SystemExit(f"duplicate remote asset: {name}")
    by_name[name] = asset
if set(by_name) != set(names):
    missing = sorted(set(names) - set(by_name))
    extra = sorted(set(by_name) - set(names))
    raise SystemExit(f"remote asset set mismatch: missing={missing} extra={extra}")
for name in names:
    path = os.path.join(directory, name)
    size = os.path.getsize(path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    asset = by_name[name]
    if asset.get("size") != size:
        raise SystemExit(f"remote size mismatch for {name}: {asset.get('size')} != {size}")
    digest = asset.get("digest") or ""
    if digest and digest != "sha256:" + h.hexdigest():
        raise SystemExit(f"remote digest mismatch for {name}")
PY
}

fetch_release() {
  local repo=$1 tag=$2 out=$3 pages rel_id rc=0
  pages="$TMP_DIR/releases.json"
  # GET /releases/tags/<tag> returns only published releases, so enumerate
  # releases to find an existing draft for the exact tag without creating a
  # duplicate, then read that release by id.
  gh api --paginate "repos/$repo/releases?per_page=100" >"$pages" ||
    die "failed to list releases for $tag"
  rel_id=$(python3 - "$pages" "$tag" <<'PY'
import json
import sys

raw = open(sys.argv[1], encoding="utf-8").read()
tag = sys.argv[2]
decoder = json.JSONDecoder()
pos = 0
items = []
try:
    while True:
        while pos < len(raw) and raw[pos].isspace():
            pos += 1
        if pos >= len(raw):
            break
        obj, pos = decoder.raw_decode(raw, pos)
        if isinstance(obj, list):
            items.extend(obj)
        elif isinstance(obj, dict):
            items.append(obj)
except Exception as err:
    raise SystemExit(f"malformed release list: {err}")
matches = []
for r in items:
    if not isinstance(r, dict) or r.get("tag_name") != tag:
        continue
    rid = r.get("id")
    if isinstance(rid, int) and rid > 0:
        matches.append(r)
if not matches:
    raise SystemExit(2)
matches.sort(key=lambda r: (bool(r.get("draft")), -int(r.get("id") or 0)))
print(matches[0]["id"])
PY
) || rc=$?
  if [ "$rc" -eq 2 ]; then
    return 1
  fi
  [ "$rc" -eq 0 ] || die "failed to parse release list for $tag"
  [[ $rel_id =~ ^[1-9][0-9]*$ ]] || die "invalid release id for $tag: $rel_id"
  gh api "repos/$repo/releases/$rel_id" >"$out" ||
    die "failed to read release $rel_id for $tag"
  python3 - "$out" "$tag" "$rel_id" <<'PY' ||
import json
import sys

path, tag, rel_id = sys.argv[1:]
release = json.load(open(path, encoding="utf-8"))
if not isinstance(release, dict):
    raise SystemExit("release response is not an object")
if release.get("tag_name") != tag or release.get("id") != int(rel_id):
    raise SystemExit("release response does not match exact tag/id")
PY
    die "failed to verify release $rel_id for $tag"
}

cmd_publish() {
  [ $# -eq 4 ] || usage
  local tag=$1 sha=$2 branch=$3 dir=$4
  validate_repo
  local repo=$GITHUB_REPOSITORY
  [[ $tag =~ $TAG_RE ]] || die "invalid module release tag: $tag"
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || die "invalid commit SHA: $sha"
  [ -n "${GH_TOKEN:-}" ] || die "GH_TOKEN is required in the publish job"
  command -v gh >/dev/null 2>&1 || die "gh CLI is required"
  verify_build "$dir"

  TMP_DIR=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/protom-release.XXXXXX")
  local release_json="$TMP_DIR/release.json"
  local notes="$TMP_DIR/notes.md"
  local files=("${ASSETS[@]}" "$MANIFEST")
  local path
  local upload_paths=()
  for path in "${files[@]}"; do upload_paths+=("$dir/$path"); done

  local tip
  tip=$(branch_tip "$repo" "$branch")
  if [ "$tip" != "$sha" ]; then
    echo "ci-release: stale build $sha ($branch is at $tip); skipping publication" >&2
    return 0
  fi

  # Ensure the tag exists at the exact commit and never move an existing tag.
  local remote_commit
  if remote_commit=$(gh api "repos/$repo/commits/$tag" --jq .sha 2>/dev/null); then
    [ "$remote_commit" = "$sha" ] ||
      die "tag $tag points to $remote_commit, expected $sha; refusing to move it"
  else
    echo "Creating tag $tag at $sha"
    if ! gh api --method POST "repos/$repo/git/refs" \
        -f "ref=refs/tags/$tag" -f "sha=$sha" >/dev/null; then
      remote_commit=$(gh api "repos/$repo/commits/$tag" --jq .sha 2>/dev/null || true)
      [ "$remote_commit" = "$sha" ] || die "failed to create tag $tag at $sha"
    fi
    remote_commit=$(gh api "repos/$repo/commits/$tag" --jq .sha) ||
      die "failed to verify tag $tag"
    [ "$remote_commit" = "$sha" ] || die "tag $tag does not point to $sha"
  fi

  # Reuse an existing release for this tag, otherwise create an unpublished draft.
  if ! fetch_release "$repo" "$tag" "$release_json"; then
    {
      echo "Release $tag"
      echo
      echo "- Commit: \`$sha\`"
      echo "- Branch: \`$branch\`"
      echo "- Assets are covered by \`$MANIFEST\`."
      echo "- Workflow: ${GITHUB_SERVER_URL:-https://github.com}/${repo}/actions/runs/${GITHUB_RUN_ID:-unknown}"
    } >"$notes"
    echo "Creating draft release $tag"
    gh release create "$tag" --repo "$repo" --verify-tag --draft \
      --title "protoM $tag" --notes-file "$notes" >/dev/null
    fetch_release "$repo" "$tag" "$release_json" ||
      die "failed to read newly created draft release $tag"
  fi

  if assets_match "$release_json" "$dir" "${files[@]}" 2>/dev/null; then
    echo "Release assets already match for $tag"
  else
    echo "Uploading ${#files[@]} assets for $tag"
    gh release upload "$tag" "${upload_paths[@]}" --repo "$repo" --clobber
    fetch_release "$repo" "$tag" "$release_json" ||
      die "failed to read release $tag after upload"
    assets_match "$release_json" "$dir" "${files[@]}" ||
      die "uploaded assets do not match local files for $tag"
  fi

  # Re-check right before making the release public.
  tip=$(branch_tip "$repo" "$branch")
  if [ "$tip" != "$sha" ]; then
    echo "ci-release: build $sha became stale ($branch is at $tip); leaving draft unpublished" >&2
    return 0
  fi

  gh release edit "$tag" --repo "$repo" --draft=false --latest
  fetch_release "$repo" "$tag" "$release_json" ||
    die "failed to read published release $tag"
  local draft
  draft=$(python3 -c 'import json,sys; print("true" if json.load(open(sys.argv[1])).get("draft") else "false")' "$release_json")
  [ "$draft" = "false" ] || die "release $tag is still a draft"
  assets_match "$release_json" "$dir" "${files[@]}" ||
    die "published assets do not match local files for $tag"
  local latest
  latest=$(gh api "repos/$repo/releases/latest" --jq .tag_name) ||
    die "failed to verify latest release"
  [ "$latest" = "$tag" ] || die "release $tag is not marked latest (latest=$latest)"
  echo "Published $tag at $sha (latest)"
}

cmd=${1:-}
[ $# -gt 0 ] || usage
shift
case "$cmd" in
  resolve) cmd_resolve "$@" ;;
  verify-build) [ $# -eq 1 ] || usage; verify_build "$1" ;;
  publish) cmd_publish "$@" ;;
  *) usage ;;
esac
