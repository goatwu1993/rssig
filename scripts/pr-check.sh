#!/usr/bin/env bash
# BUILD-T033: the checks of a branch's commit and pull request that a script
# can make, run before each push (`make pr-check`, docs/testing.md "Checks
# before a push").
#
# Usage: scripts/pr-check.sh
#
# The commit: one on main, which is fetched and is its ancestor; a subject in
# the form of a title; no message line that starts with `#`. The text of the
# message and of the description: no `snake_case` name in the message that
# only Markdown writes or nothing does, no count of tests, cases or fixtures
# with no command on its line, no field over five lines but a list. The pull
# request: its title is the subject, and its verdict report was made from
# what the head holds.
#
# The title and the description are those of the branch's open pull request.
# PR_CHECK_DESCRIPTION names a file to read as the description in its place,
# before it is sent. PR_CHECK_ROOT names another tree and PR_CHECK_GH another
# program to run as `gh`. The script's test uses all three.
#
# Exit 0: passed. 1: a check failed. 3: none failed, but one could not run.
set -uo pipefail
export LC_ALL=C

scripts="$(cd "$(dirname "$0")" && pwd -P)"
root="${PR_CHECK_ROOT:-$(git rev-parse --show-toplevel)}"
cd "$root" || exit 1

failures=0
unread=0
fail() {
  echo "FAIL: $1"
  failures=$((failures + 1))
}
not_checked() {
  echo "NOT CHECKED: $1"
  unread=1
}

# The commit.
git fetch --quiet origin main 2>/dev/null ||
  not_checked "main was not fetched; the last one fetched is compared"
if git rev-parse --quiet --verify origin/main >/dev/null; then
  count="$(git rev-list --count origin/main..HEAD)"
  [ "$count" = 1 ] || fail "$count commits on origin/main..HEAD, not one"
  git merge-base --is-ancestor origin/main HEAD ||
    fail "main has moved: origin/main is no ancestor of HEAD; rebase on it"
else
  not_checked "there is no origin/main to compare with"
fi

subject="$(git log -1 --format=%s)"
message="$(git log -1 --format=%B)"
scopes="$(git show HEAD:scopes.yml 2>/dev/null | awk '
  /^scopes:/ { s = 1; next }
  s && /^[^ #]/ { exit }
  s && /^  [a-z0-9]+:/ { sub(/:.*/, ""); sub(/^  /, ""); print }')"
# A title: `type(scope): ID description`, the ID of that scope, or for a pull
# request of no task `type: description`; the description starts in lower case.
title_form='^(feat|fix|refactor|test|docs|build)(\(([a-z0-9]+)\))?: (.*)$'
with_id='^([A-Z][A-Z0-9]*)-T[0-9]{3} [^[:upper:][:space:]]'
without_id='^[^[:upper:][:space:]]'
titled=""
if [[ $subject =~ $title_form ]]; then
  scope="${BASH_REMATCH[3]}"
  description="${BASH_REMATCH[4]}"
  if [ -z "$scope" ]; then
    if [[ $description =~ $without_id ]]; then titled=yes; fi
  elif grep -qxF -e "$scope" <<<"$scopes" && [[ $description =~ $with_id ]]; then
    if [ "${BASH_REMATCH[1]}" = "$(tr '[:lower:]' '[:upper:]' <<<"$scope")" ]; then
      titled=yes
    fi
  fi
fi
[ -n "$titled" ] ||
  fail "the subject is not \`type(scope): ID description\` (pr-maintenance, \"Titles and merge messages\"): $subject"

hashed="$(grep -n '^#' <<<"$message" || true)"
[ -z "$hashed" ] || fail "a message line starts with \`#\`: $(head -n 1 <<<"$hashed")"

# A name the message gives in backticks, the last part of a path.
names="$(grep -oE '`([A-Za-z0-9_]+::)*[a-z0-9]+(_[a-z0-9]+)+(\(\))?`' <<<"$message" |
  tr -d '`()' | sed 's/.*:://' | sort -u || true)"
for name in $names; do
  git grep -qwF -e "$name" HEAD -- . ':(exclude)*.md' ||
    fail "the message names \`$name\`, which the tree lacks (a removed name goes without backticks)"
done

# The counts and fields of a text read from stdin: `message` or `description`.
text_problems() {
  awk -v mode="$1" '
    function flush() {
      if (lines > 5 && other > 0)
        printf "a field over five lines that is not a list, in the %s: %s\n", mode, first
      lines = 0; other = 0; tail = ""; open_span = 0
    }
    # A token with the punctuation around it taken off.
    function bare(token) {
      sub(/^[][(\047"*_~]+/, "", token)
      sub(/[][).,;:!?\047"*_~]+$/, "", token)
      return tolower(token)
    }
    # Whether token i of the line is a number that counts tests, cases or
    # fixtures, and where its noun is; 0 when it does not.
    function noun_of(i,    number, before, next_one, between, j) {
      number = token[i]
      sub(/^[][(\047"*_~]+/, "", number)
      sub(/[*_]+$/, "", number)
      if (number !~ /^[0-9]+(,[0-9]+)*$/) return 0
      # A number that names something: a PR, an exit code, a step.
      before = i > 1 ? bare(token[i - 1]) : ""
      if (before ~ /^(exit|code|version|step|round|item|section|rule|stage|rfc|pr|line)$/) return 0
      for (j = i + 1; j <= i + 2; j++) {
        next_one = bare(token[j])
        if (next_one ~ /^(tests|cases|fixtures)$/) return j
        if (number == "1" && next_one ~ /^(test|case|fixture)$/) return j
        # One word may stand between: one with a letter that ends no clause,
        # and no word that joins a sentence.
        between = token[j]
        sub(/^[][(\047"*_~]+/, "", between)
        sub(/[][)\047"*_~]+$/, "", between)
        if (between !~ /[A-Za-z]/ || between ~ /[.,;:!?]$/ || next_one ~ /^(a|an|the|of|to|in|on|at|by|as|is|are|was|were|be|and|or|for|from|with|than|then|so|it|its|no|not|that|this|these|those|has|have|had|when|if|while|because|but|where|which|who)$/) return 0
      }
      return 0
    }
    # A count in the line, the last words of the line above read with it.
    function counted(    text, command, above, total, i, j) {
      command = $0 ~ /`([A-Z_]+=("[^"`]*"|[^ `"]*) )*((make|cargo|git|gh|bash|sh|grep|rg|python3) |(scripts|\.)\/|[A-Za-z0-9_.\/-]+\.sh)[^`]*`/
      text = $0
      # Inline code, a span that wraps onto the next line included.
      if (open_span) {
        if (index(text, "`")) { sub(/^[^`]*`/, "", text); open_span = 0 }
        else text = ""
      }
      gsub(/`[^`]*`/, "", text)
      if (index(text, "`")) { sub(/`.*$/, "", text); open_span = 1 }
      # One noun of two words.
      gsub(/[Tt]est [Cc]ases/, "cases", text)
      gsub(/[Tt]est [Ff]ixtures/, "fixtures", text)
      gsub(/^[ \t]+|[ \t]+$/, "", text)
      above = split(tail, token, /[ \t]+/)
      total = split(tail " " text, token, /[ \t]+/)
      for (i = 1; i <= total; i++) {
        j = noun_of(i)
        if (j > above && !command && !(i <= above && tail_command)) {
          printf "a count with no command on its line, in the %s: %s\n", mode, $0
          break
        }
      }
      # Three words: a number, the word before it and one between it and a
      # noun on the next line.
      tail = ""
      for (i = total > 3 ? total - 2 : 1; i <= total; i++)
        tail = tail == "" ? token[i] : tail " " token[i]
      tail_command = command
      split("", token)
    }
    { sub(/[ \t\r]+$/, "") }
    # A fence opens or closes a code block; three backticks with more on the
    # line are inline code.
    /^[ \t]*```[^`]*$/ { fence = !fence; tail = ""; open_span = 0; next }
    fence { next }
    /^(Co-Authored-By|Claude-Session):/ { next }
    /Generated with \[Claude Code\]/ || /^https:\/\/claude\.ai\/code\// { next }
    # What a host puts under a description in place of those: a rule and
    # its own line.
    /^---[ \t]*$/ || /^_Generated by \[Claude Code\]/ { next }
    mode == "message" && NR == 1 { next }
    mode == "description" && /^## / { flush(); section = substr($0, 4); next }
    mode == "message" && /^[ \t]*$/ { flush(); section = ""; next }
    mode == "message" && /^(Entries|Cases|Owner|Also finishes|Follow-ups):/ {
      flush(); section = $0; sub(/:.*/, "", section)
    }
    /^[ \t]*$/ { tail = ""; open_span = 0; next }
    section ~ /^(Verdict report|Review ledger)/ { next }
    {
      if (lines == 0) first = $0
      # A list item, or the bare label over a list.
      if ($0 !~ /^[ \t]*([-*]|[0-9]+\.) / && !(lines == 0 && $0 ~ /:[ \t]*$/))
        other++
      lines++
    }
    section == "Owner" || section ~ /^Owner.*answers/ { next }
    { counted() }
    END {
      flush()
      if (fence) printf "a code block that is not closed, in the %s\n", mode
    }
  '
}
report_text_problems() {
  local problem found
  if ! found="$(text_problems "$1" <<<"$2")"; then
    not_checked "the counts and fields of the $1: awk failed"
    return
  fi
  while IFS= read -r problem; do
    [ -z "$problem" ] || fail "$problem"
  done <<<"$found"
}
report_text_problems message "$message"

# The pull request.
pull=""
gh="${PR_CHECK_GH:-gh}"
if ! branch="$(git symbolic-ref --quiet --short HEAD)"; then
  not_checked "the pull request: HEAD is on no branch"
elif ! command -v "$gh" >/dev/null 2>&1; then
  not_checked "the pull request: gh is not installed"
else
  slug="$({ git remote get-url origin 2>/dev/null || true; } |
    sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"
  # A branch pushed under another name has that name's pull request: asked
  # for when this name has none. Not the parent of a stacked branch, which
  # HEAD has only gone past.
  other=""
  upstream="$(git rev-parse --abbrev-ref '@{upstream}' 2>/dev/null || true)"
  case $upstream in
  origin/main) ;;
  origin/*)
    if [ "$(git rev-parse '@{upstream}')" = "$(git rev-parse HEAD)" ] ||
      ! git merge-base --is-ancestor '@{upstream}' HEAD; then
      other="${upstream#origin/}"
    fi
    ;;
  esac
  asked=yes
  for name in "$branch" "$other"; do
    [ -n "$name" ] || continue
    if ! pull="$("$gh" api "repos/$slug/pulls?state=open&head=${slug%%/*}:$name" \
      --jq '.[0] // empty | "\(.number)\n\(.title)\n\(.body // "")"' 2>/dev/null)"; then
      not_checked "the pull request: gh could not read it"
      pull=""
      asked=""
      break
    fi
    [ -z "$pull" ] || break
  done
  if [ -z "$pull" ] && [ -n "$asked" ]; then
    echo "no open pull request for $branch: its title is not checked"
  fi
fi
body=""
if [ -n "$pull" ]; then
  title="$(sed -n 2p <<<"$pull" | tr -d '\r')"
  body="$(sed -n '3,$p' <<<"$pull" | tr -d '\r')"
  [ "$title" = "$subject" ] ||
    fail "the pull request's title is not the commit's subject: $title"
fi
if [ -n "${PR_CHECK_DESCRIPTION:-}" ]; then
  if [ -f "$PR_CHECK_DESCRIPTION" ]; then
    body="$(tr -d '\r' <"$PR_CHECK_DESCRIPTION")"
  else
    fail "there is no description file $PR_CHECK_DESCRIPTION"
    body=""
  fi
fi
if [ -n "$body" ]; then
  report_text_problems description "$body"
  if grep -qE '^## Verdict report|^[[:space:]]*base: merge-base of' <<<"$body"; then
    reported="$(sed -nE 's/^[[:space:]]*head: [0-9a-f]+, inputs ([0-9a-f]+)[[:space:]]*$/\1/p' <<<"$body")"
    if [ -z "$reported" ]; then
      fail "the verdict report names no inputs; run \`make verdict-report\` again"
    elif ! current="$("$scripts/verdict-inputs.sh" "$root" HEAD)"; then
      not_checked "the verdict report: the head's inputs could not be listed"
    elif grep -qvxF -e "$current" <<<"$reported"; then
      fail "the verdict report was made from other inputs than the head's (an uncommitted file under them counts); commit or remove such files and run \`make verdict-report\` again"
    fi
  fi
fi

if [ "$failures" -gt 0 ]; then
  echo "pr-check: $failures failed"
  exit 1
fi
if [ "$unread" -ne 0 ]; then
  echo "pr-check: not all was checked"
  exit 3
fi
echo "pr-check: passed"
