#!/bin/bash
# CI release helper for dracula-q/protoM.
#
#   bash scripts/ci-release.sh resolve <sha>
#   bash scripts/ci-release.sh verify-build <dir>
#   bash scripts/ci-release.sh publish <tag> <sha> <branch> <dir>
#
# `resolve` reuses an existing v1.0.<patch> tag pointing at <sha>; otherwise it
# allocates v1.0.<max patch + 1> from existing v1.0.* tags (v1.0.0 when none
# exist yet). Legacy non-semver tags (v1.0, v1.2) and v0.1.* tags are ignored
# and never modified. Publication creates an unpublished draft through
# the API, addresses it by its returned id, tolerates eventual consistency while
# assets and publication status propagate, verifies every uploaded asset,
# checks that <branch> still points at <sha>, and only then publishes and marks
# the release as latest.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG_RE='^v1\.0\.([0-9]+)$'
POLL_ATTEMPTS=10
POLL_DELAY=1
FIND_ATTEMPTS=5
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
  done < <(git -C "$ROOT" tag --list 'v1.0.*' 2>/dev/null || true)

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
  done < <(git -C "$ROOT" tag --list 'v1.0.*' 2>/dev/null || true)

  printf 'v1.0.%d\n' "$((max + 1))"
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
    digest = asset.get("digest")
    expected = "sha256:" + h.hexdigest()
    if digest != expected:
        raise SystemExit(f"remote digest mismatch for {name}: {digest!r} != {expected!r}")
PY
}

tag_commit() {
  local repo=$1 tag=$2
  gh api "repos/$repo/commits/$tag" --jq .sha 2>/dev/null
}

list_release_id() {
  local repo=$1 tag=$2 pages="$TMP_DIR/releases.json" rc=0 rel_id=""
  gh api --paginate "repos/$repo/releases?per_page=100" >"$pages" 2>/dev/null ||
    return 3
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
except Exception:
    raise SystemExit(3)
matches = []
for release in items:
    if not isinstance(release, dict) or release.get("tag_name") != tag:
        continue
    rid = release.get("id")
    if isinstance(rid, int) and not isinstance(rid, bool) and rid > 0:
        matches.append(release)
if not matches:
    raise SystemExit(2)
matches.sort(key=lambda r: (bool(r.get("draft")), -int(r.get("id") or 0)))
print(matches[0]["id"])
PY
) || rc=$?
  if [ "$rc" -eq 2 ]; then
    return 1
  fi
  if [ "$rc" -eq 0 ] && [[ $rel_id =~ ^[1-9][0-9]*$ ]]; then
    printf '%s\n' "$rel_id"
    return 0
  fi
  return 3
}

find_existing_release_id() {
  local repo=$1 tag=$2 attempt rc rel_id
  FOUND_RELEASE_ID=""
  for ((attempt = 1; attempt <= FIND_ATTEMPTS; attempt++)); do
    rc=0
    rel_id=$(list_release_id "$repo" "$tag") || rc=$?
    if [ "$rc" -eq 0 ]; then
      FOUND_RELEASE_ID=$rel_id
      return 0
    fi
    [ "$rc" -eq 1 ] || die "failed to list releases for $tag"
    if [ "$attempt" -lt "$FIND_ATTEMPTS" ]; then sleep "$POLL_DELAY"; fi
  done
  return 1
}

read_release_by_id() {
  local repo=$1 id=$2 out=$3 tag=$4 tmp="$out.tmp" rc=0
  rm -f -- "$tmp"
  if ! gh api "repos/$repo/releases/$id" >"$tmp" 2>/dev/null; then
    rm -f -- "$tmp"
    return 1
  fi
  python3 - "$tmp" "$tag" "$id" >/dev/null 2>&1 <<'PY' || rc=$?
import json
import sys

path, tag, rel_id = sys.argv[1:]
with open(path, encoding="utf-8") as f:
    release = json.load(f)
if not isinstance(release, dict):
    raise SystemExit("release response is not an object")
if release.get("tag_name") != tag or release.get("id") != int(rel_id):
    raise SystemExit("release response does not match exact tag/id")
PY
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$tmp"
    return 1
  fi
  mv -f -- "$tmp" "$out"
}

wait_release_by_id() {
  local repo=$1 id=$2 tag=$3 out=$4 attempt
  for ((attempt = 1; attempt <= POLL_ATTEMPTS; attempt++)); do
    if read_release_by_id "$repo" "$id" "$out" "$tag"; then
      return 0
    fi
    if [ "$attempt" -lt "$POLL_ATTEMPTS" ]; then sleep "$POLL_DELAY"; fi
  done
  return 1
}

created_release_id() {
  python3 - "$1" "$2" <<'PY'
import json
import sys

path, tag = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as f:
        release = json.load(f)
except Exception as err:
    raise SystemExit(f"invalid create response: {err}")
if not isinstance(release, dict):
    raise SystemExit("create response is not an object")
rid = release.get("id")
if not isinstance(rid, int) or isinstance(rid, bool) or rid <= 0:
    raise SystemExit("create response has invalid release id")
if release.get("tag_name") != tag:
    raise SystemExit(f"create response tag mismatch: {release.get('tag_name')!r}")
if release.get("draft") is not True:
    raise SystemExit("newly created release is not a draft")
print(rid)
PY
}

release_is_published() {
  python3 - "$1" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as f:
        release = json.load(f)
except Exception:
    raise SystemExit(2)
if not isinstance(release, dict):
    raise SystemExit(2)
raise SystemExit(0 if release.get("draft") is False else 1)
PY
}

upload_release_assets() {
  local repo=$1 tag=$2 attempt
  shift 2
  for ((attempt = 1; attempt <= POLL_ATTEMPTS; attempt++)); do
    if gh release upload "$tag" "$@" --repo "$repo" --clobber; then
      return 0
    fi
    if [ "$attempt" -lt "$POLL_ATTEMPTS" ]; then
      echo "ci-release: release $tag is not ready for upload; retrying" >&2
      sleep "$POLL_DELAY"
    fi
  done
  return 1
}

wait_assets_ready() {
  local repo=$1 id=$2 tag=$3 out=$4 dir=$5 attempt
  shift 5
  for ((attempt = 1; attempt <= POLL_ATTEMPTS; attempt++)); do
    if read_release_by_id "$repo" "$id" "$out" "$tag" &&
       assets_match "$out" "$dir" "$@" 2>/dev/null; then
      return 0
    fi
    if [ "$attempt" -lt "$POLL_ATTEMPTS" ]; then sleep "$POLL_DELAY"; fi
  done
  return 1
}

wait_published_release() {
  local repo=$1 id=$2 tag=$3 out=$4 dir=$5 attempt
  shift 5
  for ((attempt = 1; attempt <= POLL_ATTEMPTS; attempt++)); do
    if read_release_by_id "$repo" "$id" "$out" "$tag" &&
       release_is_published "$out" &&
       assets_match "$out" "$dir" "$@" 2>/dev/null; then
      return 0
    fi
    if [ "$attempt" -lt "$POLL_ATTEMPTS" ]; then sleep "$POLL_DELAY"; fi
  done
  return 1
}

wait_latest() {
  local repo=$1 tag=$2 attempt latest=""
  for ((attempt = 1; attempt <= POLL_ATTEMPTS; attempt++)); do
    latest=""
    if latest=$(gh api "repos/$repo/releases/latest" --jq .tag_name 2>/dev/null) &&
       [ "$latest" = "$tag" ]; then
      return 0
    fi
    if [ "$attempt" -lt "$POLL_ATTEMPTS" ]; then sleep "$POLL_DELAY"; fi
  done
  echo "ci-release: release $tag is not marked latest${latest:+ (latest=$latest)}" >&2
  return 1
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
  local create_json="$TMP_DIR/create.json"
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
  local remote_commit="" attempt create_ok=false tag_ok=false
  if remote_commit=$(tag_commit "$repo" "$tag") && [ -n "$remote_commit" ]; then
    [[ $remote_commit =~ ^[0-9a-f]{40}$ ]] ||
      die "invalid commit SHA for tag $tag: $remote_commit"
    [ "$remote_commit" = "$sha" ] ||
      die "tag $tag points to $remote_commit, expected $sha; refusing to move it"
  else
    echo "Creating tag $tag at $sha"
    if gh api --method POST "repos/$repo/git/refs" \
        -f "ref=refs/tags/$tag" -f "sha=$sha" >/dev/null; then
      create_ok=true
    fi
    for ((attempt = 1; attempt <= POLL_ATTEMPTS; attempt++)); do
      remote_commit=""
      if remote_commit=$(tag_commit "$repo" "$tag") && [ -n "$remote_commit" ]; then
        [[ $remote_commit =~ ^[0-9a-f]{40}$ ]] ||
          die "invalid commit SHA for tag $tag: $remote_commit"
        [ "$remote_commit" = "$sha" ] ||
          die "tag $tag points to $remote_commit, expected $sha; refusing to move it"
        tag_ok=true
        break
      fi
      if [ "$attempt" -lt "$POLL_ATTEMPTS" ]; then sleep "$POLL_DELAY"; fi
    done
    if [ "$tag_ok" != true ]; then
      if [ "$create_ok" = true ]; then
        die "failed to verify tag $tag at $sha"
      fi
      die "failed to create tag $tag at $sha"
    fi
  fi

  # Reuse an existing release for this tag, otherwise create an unpublished draft.
  local rel_id=""
  if find_existing_release_id "$repo" "$tag"; then
    rel_id=$FOUND_RELEASE_ID
  else
    {
      echo "Release $tag"
      echo
      echo "- Commit: \`$sha\`"
      echo "- Branch: \`$branch\`"
      echo "- Workflow: ${GITHUB_SERVER_URL:-https://github.com}/${repo}/actions/runs/${GITHUB_RUN_ID:-unknown}"
      echo
      echo "Files:"
      echo '- `protom-vps.tar.gz` — recommended VPS installation bundle: `install.py`, `protom-server` for Linux amd64/arm64 and their checksums.'
      echo '- `protom-server-linux-amd64.tar.gz`, `protom-server-linux-arm64.tar.gz` — standalone server binary, example configs and LICENSE.'
      echo '- `protom-relay-linux-amd64.tar.gz`, `protom-relay-linux-arm64.tar.gz` — standalone blind relay binary and LICENSE.'
      echo '- `SHA256SUMS` — SHA-256 checksums for every release file; verify with `sha256sum -c SHA256SUMS`.'
      echo
      echo "Known limitations:"
      echo '- Transfer and concurrency checks ran on loopback (including E2E and `-race` suites); carrier-network field measurements are still pending.'
      echo '- No independent cryptographic audit has been performed yet (handshake, key derivation, Elligator encoding, nonce strategy); until then the protocol is a research prototype, and residual risks are listed in `docs/protocol.md` (sections 13.2, 13.3 and 15).'
    } >"$notes"
    echo "Creating draft release $tag"
    if gh api --method POST "repos/$repo/releases" \
        -f "tag_name=$tag" \
        -f "target_commitish=$sha" \
        -F "draft=true" \
        -f "name=protoM $tag" \
        -F "body=@$notes" >"$create_json"; then
      rel_id=$(created_release_id "$create_json" "$tag") ||
        die "failed to verify newly created draft release $tag"
    else
      # A concurrent run may have created the release first; adopt it if visible.
      if find_existing_release_id "$repo" "$tag"; then
        rel_id=$FOUND_RELEASE_ID
      else
        die "failed to create draft release $tag"
      fi
    fi
    [[ $rel_id =~ ^[1-9][0-9]*$ ]] || die "invalid release id for $tag: $rel_id"
  fi
  wait_release_by_id "$repo" "$rel_id" "$tag" "$release_json" ||
    die "failed to read release $rel_id for $tag"

  if assets_match "$release_json" "$dir" "${files[@]}" 2>/dev/null; then
    echo "Release assets already match for $tag"
  else
    if release_is_published "$release_json"; then
      die "published release $tag (id $rel_id) does not match local assets; refusing to modify it"
    fi
    echo "Uploading ${#files[@]} assets for $tag"
    upload_release_assets "$repo" "$tag" "${upload_paths[@]}" ||
      die "failed to upload assets for $tag"
    wait_assets_ready "$repo" "$rel_id" "$tag" "$release_json" "$dir" "${files[@]}" ||
      die "uploaded assets do not match local files for $tag"
  fi

  # Re-check right before making the release public.
  tip=$(branch_tip "$repo" "$branch")
  if [ "$tip" != "$sha" ]; then
    echo "ci-release: build $sha became stale ($branch is at $tip); leaving draft unpublished" >&2
    return 0
  fi

  if release_is_published "$release_json"; then
    echo "Release $tag is already published"
  else
    gh api --method PATCH "repos/$repo/releases/$rel_id" \
      -F draft=false -f make_latest=true >/dev/null ||
      die "failed to publish release $tag (id $rel_id)"
    wait_published_release "$repo" "$rel_id" "$tag" "$release_json" "$dir" "${files[@]}" ||
      die "release $tag did not become published with matching assets"
  fi
  wait_latest "$repo" "$tag" || die "failed to verify latest release"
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
