#!/usr/bin/env bash
# BUILD-T034: gives a new task of this branch another number when main took
# the one it has (the pr-maintenance skill, "One commit" and commands.md).
#
# Usage: scripts/rename-task.sh CRL-T012
#
# Run it on the branch's one commit, with nothing uncommitted, before the
# rebase: until then main's task of that number is not in the tree, so each
# place that names the ID means the new one. After the rebase both have it,
# and the script refuses. It takes the first number that neither main nor the
# branch has, so of two new tasks the first goes past the second. It writes
# the ID and its lowercase form anew in every file the commit changes, in
# their names and in the message, writes the scope's row of the number table
# in TODO.md, and amends the commit. It prints the pair for `make pr-check`
# (PR_CHECK_RENUMBERED) and the row to keep in the rebase.
#
# It does not see a number in another form than the whole ID (`T012`,
# `CRL-T011/012`), a binary file, the pull request's title and description, or
# what is not committed.
#
# Exit 0: renamed. 1: refused, with nothing changed, unless it says that the
# amend failed.
set -euo pipefail
export LC_ALL=C

die() {
  echo "rename-task: $1" >&2
  exit 1
}

old="${1:-}"
[[ $# -eq 1 && $old =~ ^([A-Z][A-Z0-9]*)-T([0-9]{3})$ ]] ||
  die "Usage: scripts/rename-task.sh CRL-T012"
scope="${BASH_REMATCH[1]}"
number=$((10#${BASH_REMATCH[2]}))
cd "$(git rev-parse --show-toplevel)"
[ -z "$(git status --porcelain --untracked-files=no)" ] ||
  die "there are uncommitted changes"
git fetch --quiet origin main 2>/dev/null || die "main was not fetched"
base="$(git merge-base origin/main HEAD)" || die "no commit is shared with main"
count="$(git rev-list --count "$base..HEAD")"
[ "$count" = 1 ] || die "$count commits on main, not one"

# The next number of the scope in a commit's table.
next_in() {
  local row
  row="$(git show "$1:TODO.md" | sed -nE "s/^\\| \`$scope\` \\| \`$scope-T([0-9]{3})\` \\|.*/\\1/p")"
  [[ $row =~ ^[0-9]{3}$ ]] || die "no row for $scope in the number table of $1"
  echo $((10#$row))
}
before="$(next_in "$base")"
ours="$(next_in HEAD)"
mains="$(next_in origin/main)"
[ "$number" -ge "$before" ] ||
  die "main had $old before this commit, so not every place that names it is the commit's; after a rebase, go back to the head before it"
[ "$number" -lt "$ours" ] || die "the commit takes no number $old"
[ "$number" -lt "$mains" ] || die "main has not taken $old, so it stays"
to=$((ours > mains ? ours : mains))
new="$(printf '%s-T%03d' "$scope" "$to")"
next="$(printf '%s-T%03d' "$scope" $((to + 1)))"

# The type and title for the row: the row's own when the task was the last
# taken, else those of its entry, else the subject's: work the owner gave with
# no ID has no entry (the take-task skill, "Claim it").
lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }
title="$({
  sed -nE "s/^\\| \`$scope\` \\| [^|]* \\| $old (.*) \\|\$/\\1/p" TODO.md
  # The entry as one line, since its title may wrap.
  awk -v start="- [ ] **$old** " '
    index($0, start) == 1 { text = substr($0, length(start) + 1); inside = 1; next }
    inside && /^[ \t]+[^ \t]/ { sub(/^[ \t]+/, ""); text = text " " $0; next }
    inside { exit }
    END { if (text != "") print text }' TODO.md |
    sed -E 's/\. .*//; s/\.$//; s/ \(owner decision[^)]*\)$//'
  git log -1 --format=%s | sed -nE "s/^([a-z]+)\([a-z0-9]+\): $old (.*)\$/\1: \2/p"
} | sed -n 1p)"
[ -n "$title" ] || die "no row, entry or subject gives $old a title"

# The same substitution as `scripts/pr-check.sh` makes for a renumbered task.
script="s/$old([^0-9]|\$)/$new\\1/g;s/$(lower "$old")([^0-9]|\$)/$(lower "$new")\\1/g"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
git diff --name-only --no-renames --diff-filter=d -z "$base" HEAD >"$scratch/paths"
while IFS= read -r -d '' path; do
  renamed="$(sed -E "$script" <<<"$path")"
  if [ "$renamed" != "$path" ] && { [ -e "$renamed" ] || [ -L "$renamed" ]; }; then
    die "$path cannot be renamed: $renamed is there"
  fi
done <"$scratch/paths"
while IFS= read -r -d '' path; do
  # Written over, not replaced, so that the file keeps its mode.
  if [ ! -L "$path" ] && grep -qIiE "$old([^0-9]|\$)" "$path"; then
    sed -E "$script" "$path" >"$scratch/text"
    cat "$scratch/text" >"$path"
  fi
  renamed="$(sed -E "$script" <<<"$path")"
  if [ "$renamed" != "$path" ]; then
    mkdir -p "$(dirname "$renamed")"
    git mv "$path" "$renamed"
  fi
done <"$scratch/paths"

row="| \`$scope\` | \`$next\` | $new $title |"
ROW="$row" awk -v start="| \`$scope\` | " '
  /^#/ { table = ($0 ~ /^### Next task numbers[ \t]*$/) }
  table && index($0, start) == 1 { print ENVIRON["ROW"]; next }
  { print }' TODO.md >"$scratch/text"
cat "$scratch/text" >TODO.md

git log -1 --format=format:%B | sed -E "$script" >"$scratch/message"
git commit --quiet --amend --all --cleanup=verbatim -F "$scratch/message" ||
  die "the amend failed and the rename is in the files: \`git reset --hard\` takes it back"

echo "renamed $old to $new in the commit, its message included"
echo "in the rebase, keep this row of the number table in TODO.md, and main's rows of the scopes the commit does not change:"
echo "$row"
echo "after it, with the title and the description renamed too, the check of the rebase:"
echo "PR_CHECK_REBASED_FROM=<the head last pushed> PR_CHECK_RENUMBERED=\"$old=$new\" make pr-check"
