#!/usr/bin/env bash
# Bump the xaea Homebrew formula and cask in the tap repo by opening a pull
# request against it — never pushing to the default branch. Run by the
# "homebrew" job of .github/workflows/release.yml after the release is public.
#
# The edits themselves are Homebrew's: `brew bump-cask-pr` and
# `brew bump-formula-pr` rewrite the version/sha/url stanzas through their AST
# layer and emit a proposal (--write-pr-to) instead of touching git. This
# script then applies the proposals to a fresh clone of the tap, verifies the
# result, and opens one PR carrying both files.
#
# Supply chain: the cask's sha256 comes from the release's checksums file and
# is re-verified against the downloaded archive; the formula's sha256 is
# measured from the source archive for the tag (GitHub generates it; the bytes
# are not stable, so it can only be pinned by measuring).
#
# Environment:
#   TAG                  release tag, e.g. v0.2.2; falls back to the first
#                        argument, then to GITHUB_REF_NAME when it looks like
#                        a tag (the release workflow passes it as $1)
#   GH_TOKEN             token that can push branches to and open PRs in the
#                        tap repo; the release workflow's GITHUB_TOKEN can't
#                        (required)
#   HOMEBREW_TAP_REPO    tap repo, owner/name (default timsutton/homebrew-formulae)
#   HOMEBREW_TAP_BRANCH  tap default branch (default master)
#   HOMEBREW_READ_TOKEN  optional token for reading the xaea release when the
#                        tap token cannot (e.g. a private xaea repo)
#   GITHUB_REPOSITORY    the xaea repo, owner/name (defaults to timsutton/xaea)
#   RUNNER_TEMP          scratch dir (defaults to a temp dir)
set -euo pipefail

: "${GH_TOKEN:?GH_TOKEN must be able to push to and open PRs in the tap repo}"

# The GitHub-hosted Linux runners do not ship Homebrew; install it if missing
# (the macOS runners, used for real builds, already have it).
if ! command -v brew >/dev/null 2>&1; then
  curl -fsSL --retry 3 https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | NONINTERACTIVE=1 bash
fi
if [ -x /home/linuxbrew/.linuxbrew/bin/brew ]; then
  eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"
elif [ -x /opt/homebrew/bin/brew ]; then
  eval "$(/opt/homebrew/bin/brew shellenv)"
elif [ -x /usr/local/Homebrew/bin/brew ]; then
  eval "$(/usr/local/Homebrew/bin/brew shellenv)"
fi
command -v brew >/dev/null 2>&1 || { echo "::error::brew is still not on PATH after install" >&2; exit 1; }

# Tag resolution: the first argument wins; otherwise GITHUB_REF_NAME is used
# when it looks like a tag (on a tag push it is the tag; on a dispatch it is
# the branch, so a branch name is rejected rather than trusted).
tag="${1:-}"
if [ -z "$tag" ]; then
  case "${GITHUB_REF_NAME:-}" in
    v[0-9]*.[0-9]*.[0-9]*) tag="$GITHUB_REF_NAME" ;;
  esac
fi
if [ -z "$tag" ]; then
  echo "::error::no tag: pass v.X.Y.Z as the argument or run from a tag" >&2
  exit 1
fi
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "::error::tag must look like v0.0.0, not '$tag'" >&2; exit 1 ;;
esac
version="${tag#v}"

tap_repo="${HOMEBREW_TAP_REPO:-timsutton/homebrew-formulae}"
tap_branch="${HOMEBREW_TAP_BRANCH:-master}"
tap_owner="${tap_repo%%/*}"
xaea_repo="${GITHUB_REPOSITORY:-timsutton/xaea}"
branch="xaea-${version}"
work="${RUNNER_TEMP:-$(mktemp -d)}/brew-bump"
mkdir -p "$work"

# --- hashes ---------------------------------------------------------------

# The formula builds from the source tag. GitHub's archive tarball for a tag
# is generated, so its bytes are not stable across fetches; measure it once
# and pin that — it is the only value the formula can correctly carry.
src="$work/xaea-$version-src.tar.gz"
curl -fsSL --retry 3 \
  "https://github.com/$xaea_repo/archive/refs/tags/$tag.tar.gz" -o "$src"
src_sha=$(shasum -a 256 "$src" | awk '{print $1}')

# The cask installs the darwin universal archive published with the release.
# Take its sha256 from the release's checksums file, then verify the archive
# we downloaded against it so a corrupt or swapped asset can't slip in.
sums_name="xaea_${version}_checksums.txt"
archive_name="xaea_${version}_darwin_universal.tar.gz"
archive="$work/$archive_name"
# Reading the release may need a different token than pushing to the tap.
GH_TOKEN="${HOMEBREW_READ_TOKEN:-$GH_TOKEN}" gh release download "$tag" \
  --repo "$xaea_repo" --pattern "$sums_name" --pattern "$archive_name" \
  --dir "$work"
cask_sha=$(awk -v f="$archive_name" '$2 == f {print $1}' "$work/$sums_name")
if [ -z "$cask_sha" ]; then
  echo "::error::no $archive_name entry in $sums_name" >&2
  exit 1
fi
curl -fsSL --retry 3 \
  "https://github.com/$xaea_repo/releases/download/$tag/$archive_name" \
  -o "$archive"
actual=$(shasum -a 256 "$archive" | awk '{print $1}')
if [ "$actual" != "$cask_sha" ]; then
  echo "::error::$archive_name sha256 $actual does not match $sums_name ($cask_sha)" >&2
  exit 1
fi

# --- let Homebrew make the edits ------------------------------------------

# brew needs the tap installed under its own name to run the bump commands.
# Clone it with the token in the origin URL, then tap the local path: brew
# keeps the clone (and its authenticated origin) instead of re-cloning over
# SSH or anonymously, which a GitHub-URL tap would do.
rm -rf "$work/tap" "$work/proposals-cask" "$work/proposals-formula"
mkdir -p "$work/proposals-cask" "$work/proposals-formula"
git clone --quiet --depth 1 --branch "$tap_branch" \
  "https://x-access-token:$GH_TOKEN@github.com/$tap_repo.git" "$work/tap"
brew tap "$tap_owner/brew-bump-xaea" "$work/tap" >/dev/null
brew trust "$tap_owner/brew-bump-xaea" >/dev/null
full_name="$tap_owner/brew-bump-xaea/xaea"

# Each bump command writes its proposal as <name>.json, and both are named
# xaea.json, so they go to separate directories to keep both.
export HOMEBREW_GITHUB_API_TOKEN="$GH_TOKEN"
brew bump-cask-pr "$full_name" --version="$version" --sha256="$cask_sha" \
  --write-pr-to="$work/proposals-cask" --no-audit --no-style
brew bump-formula-pr "$full_name" \
  --url="https://github.com/$xaea_repo/archive/refs/tags/$tag.tar.gz" \
  --sha256="$src_sha" \
  --write-pr-to="$work/proposals-formula" --no-audit

cask_json="$work/proposals-cask/xaea.json"
formula_json="$work/proposals-formula/xaea.json"
for proposal in "$cask_json" "$formula_json"; do
  if [ ! -f "$proposal" ]; then
    echo "::error::brew did not write a proposal at $proposal" >&2
    exit 1
  fi
done

# --- apply the proposals to the clone --------------------------------------

cd "$work/tap"
# If a PR for this version is already open, leave it alone: deleting the head
# branch would close it, and re-pushing would not reopen it.
open_prs=$(gh pr list --repo "$tap_repo" --head "$branch" --state open --json number --jq 'length')
if [ "$open_prs" != "0" ]; then
  echo "A PR for $branch is already open; leaving it alone."
  exit 0
fi
# A leftover branch from an earlier failed run is replaced, not collided with.
git push --quiet origin --delete "$branch" 2>/dev/null || true
git switch -c "$branch"
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

# The proposals are generated against the tap's current HEAD; if the clone
# moved since (another release merged, a manual edit), refuse rather than
# silently apply stale content.
for proposal in "$cask_json" "$formula_json"; do
  base=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['base'])" "$proposal")
  head=$(git rev-parse HEAD)
  if [ "$base" != "$head" ]; then
    echo "::error::proposal base $base != tap HEAD $head — tap moved since generation" >&2
    exit 1
  fi
done

python3 - "$cask_json" "$formula_json" <<'PY'
import json, re, sys

cask = json.load(open(sys.argv[1]))
formula = json.load(open(sys.argv[2]))

with open("Casks/xaea.rb", "w") as f:
    f.write(cask["casks"]["xaea"])
# brew leaves the previous version's bottle block in place, which would point at
# bottles that don't match this version. The tap's publish workflow adds the new
# one; without it the formula builds from source.
source = formula["formulae"]["xaea"]
if source != open("xaea.rb").read():
    source = re.sub(r"^  bottle do\n.*?^  end\n\n?", "", source, flags=re.MULTILINE | re.DOTALL)
with open("xaea.rb", "w") as f:
    f.write(source)
PY

if git diff --quiet; then
  echo "Tap already at $version; nothing to bump."
  exit 0
fi
if ! ruby -c xaea.rb >/dev/null || ! ruby -c Casks/xaea.rb >/dev/null; then
  echo "::error::edited formula/cask fail ruby -c" >&2
  exit 1
fi

git add xaea.rb Casks/xaea.rb
git commit --quiet -m "xaea $version (formula, cask)"
git push --quiet origin "$branch"

# --- open the PR -------------------------------------------------------------

body="Bumps the \`xaea\` formula and cask to [$tag](https://github.com/$xaea_repo/releases/tag/$tag).

- formula: sha256 of the source archive for the tag
- cask: sha256 of \`$archive_name\`, verified against \`$sums_name\`

Don't merge this directly: once the checks pass, run the tap's [Publish bottles](https://github.com/$tap_repo/actions/workflows/publish.yml) workflow with this PR's number. It uploads the bottles and pushes these changes to \`$tap_branch\`.

Edits made with \`brew bump-cask-pr\` / \`brew bump-formula-pr\`; PR opened by the xaea release workflow."

gh pr create --repo "$tap_repo" --base "$tap_branch" --head "$branch" \
  --title "xaea $version (formula, cask)" --body "$body"