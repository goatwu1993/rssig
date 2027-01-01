#!/usr/bin/env bash
# BUILD-T033: the checks of a branch's commit and pull request that a script
# can make, run before each push (`make pr-check`, docs/testing.md "Checks
# before a push").
#
# Usage: scripts/pr-check.sh
#
# What it fails:
#   - the commit: not one on main, which is fetched; a subject that is no title;
#     a line that starts with `#`;
#   - the message: a `snake_case` name that only Markdown writes or nothing
#     does; a count of tests, cases or fixtures with no command on its line; a
#     field over five lines that is no list;
#   - the changelog: a line more, which release-please alone writes;
#   - the lists that only shrink: a name more, or a higher number;
#   - the text files: a line that git writes at a conflict;
#   - the pull request: a title that is not the subject; a description that is
#     not the form (`tests/repository/forms.rs`) or has a count with no
#     command; out of draft, one with an open question, an item not shown or
#     a path the commit leaves alone.
#
# It prints, and does not fail, that main has moved.
#
# The title and the description are those of the branch's open pull request, or
# of the one PR_CHECK_NUMBER names: that one must be read.
# PR_CHECK_DESCRIPTION names a file to read as the description in its place,
# before it is sent. PR_CHECK_ROOT names another tree and PR_CHECK_GH another
# program to run as `gh`. PR_CHECK_FORM names a program to run in place of
# cargo's build of the repository tests. The script's test uses all four.
#
# PR_CHECK_REBASED_FROM names the head before a rebase (DOC-T060). The script
# then prints what git could not merge by itself and what the head holds by
# hand, for the session to judge (pr-maintenance, "Rebase").
# PR_CHECK_RENUMBERED holds the new tasks renumbered in it,
# `CRL-T012=CRL-T013`, a blank between.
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

# The task a commit's subject names.
task_of() { git log -1 --format=%s "$1" | sed -nE 's/^[a-z]+\([a-z0-9]+\): ([A-Z][A-Z0-9]*-T[0-9]{3}) .*$/\1/p'; }
# What grep prints, none where nothing matches; a grep that fails gives no
# answer and fails.
found() { grep "$@" || [ $? -eq 1 ]; }

# git's own merge: no setting of the caller's has it join two sides.
own_merge() {
  git -c merge.default=text -c core.attributesFile=/dev/null merge-tree --write-tree "$@"
}

# Where the branch left main. That main has moved since is a fact for the
# session; GitHub says whether the pull request is in conflict.
base=""
if ! git rev-parse --quiet --verify origin/main >/dev/null; then
  : # Said above: there is nothing to compare with.
elif ! base="$(git merge-base origin/main HEAD 2>/dev/null)"; then
  fail "HEAD shares no commit with origin/main"
elif git merge-base --is-ancestor origin/main HEAD; then
  :
elif own_merge origin/main HEAD >/dev/null 2>&1; then
  echo "main has moved, and git merges the commit with it: no rebase is needed"
else
  echo "main has moved, and git does not merge the commit with it (a conflict, or a git older than 2.38): rebase"
fi

# The changelog's lines are written by release-please (docs/release.md).
lines_of() { git show "$1:CHANGELOG.md" 2>/dev/null | grep -c '^[-*] '; }
if [ -n "$base" ] && [ "$(lines_of HEAD)" -gt "$(lines_of "$base")" ]; then
  fail "CHANGELOG.md gains a line: release-please writes its lines (docs/release.md)"
fi

# The lists of what was over a limit, or before a form, when its check came.
for list in tests/repository/task-documents.txt tests/repository/task-entries.txt \
  tests/repository/task-entry-widths.txt; do
  if [ -n "$base" ] && was="$(git show "$base:$list" 2>/dev/null)"; then
    grown="$(awk '/^(#|$)/ { next }
      NR == FNR { most[$1] = $2; next }
      $2 > most[$1] { print $1; exit }' <(printf '%s\n' "$was") <(git show "HEAD:$list" 2>/dev/null))"
    [ -z "$grown" ] || fail "$list only shrinks, and has $grown added or raised"
  fi
done

# A conflict marker, in any text file of the commit: one on main is a defect
# too. `=======` alone is what a conflict half cleaned leaves.
marker='^(<{7}|>{7}|[|]{7})([[:space:]]|$)|^={7}[[:space:]]*$'
if marked="$(git grep --no-color --no-column -nIE -e "$marker" HEAD --)"; then
  fail "a conflict marker is left in the commit: $(sed -E 's/^HEAD:(.*:[0-9]+):[<>|=]{7}.*$/\1/' <<<"$marked" | paste -sd ' ' -)"
elif [ $? -ne 1 ]; then
  not_checked "the conflict markers: git could not search the commit"
fi

hashed="$(grep -n '^#' <<<"$message" || true)"
[ -z "$hashed" ] || fail "a message line starts with \`#\`: $(head -n 1 <<<"$hashed")"

# A name the message gives in backticks, the last part of a path.
names="$(grep -oE '`([A-Za-z0-9_]+::)*[a-z0-9]+(_[a-z0-9]+)+(\(\))?`' <<<"$message" |
  tr -d '`()' | sed 's/.*:://' | sort -u || true)"
for name in $names; do
  git grep -qwF -e "$name" HEAD -- . ':(exclude)*.md' ||
    fail "the message names \`$name\`, which the tree lacks (a removed name goes without backticks)"
done

# The counts and fields of a text read from stdin: the `message`, or the texts
# of the `description`, an item a line.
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
    # What a host puts there in place of those: a rule and its own line.
    /^---[ \t]*$/ || /^_Generated by \[Claude Code\]/ { next }
    mode == "message" && NR == 1 { next }
    mode == "message" && /^[ \t]*$/ { flush(); section = ""; next }
    mode == "message" && /^(Entries|Cases|Renamed|Owner|Also finishes|Follow-ups):/ {
      flush(); section = $0; sub(/:.*/, "", section)
    }
    /^[ \t]*$/ { tail = ""; open_span = 0; next }
    {
      if (lines == 0) first = $0
      # A list item, or the bare label over a list.
      if ($0 !~ /^[ \t]*([-*]|[0-9]+\.) / && !(lines == 0 && $0 ~ /:[ \t]*$/))
        other++
      lines++
    }
    section == "Owner" { next }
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
slug="$({ git remote get-url origin 2>/dev/null || true; } |
  sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"
fields='"\(.draft)\n\(.title)\n\(.body // "")"'
if [ -n "${PR_CHECK_NUMBER:-}" ]; then
  pull="$("$gh" api "repos/$slug/pulls/$PR_CHECK_NUMBER" --jq "$fields" 2>/dev/null)" || pull=""
  [ -n "$pull" ] || fail "the pull request $PR_CHECK_NUMBER could not be read"
elif ! branch="$(git symbolic-ref --quiet --short HEAD)"; then
  not_checked "the pull request: HEAD is on no branch"
elif ! command -v "$gh" >/dev/null 2>&1; then
  not_checked "the pull request: gh is not installed"
else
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
      --jq ".[0] // empty | $fields" 2>/dev/null)"; then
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
ready=""
if [ -n "$pull" ]; then
  title="$(sed -n 2p <<<"$pull" | tr -d '\r')"
  body="$(sed -n '3,$p' <<<"$pull" | tr -d '\r')"
  [ "$title" = "$subject" ] ||
    fail "the pull request's title is not the commit's subject: $title"
  [ "$(head -n 1 <<<"$pull")" != false ] || ready=yes
fi
if [ -n "${PR_CHECK_DESCRIPTION:-}" ]; then
  if [ -f "$PR_CHECK_DESCRIPTION" ]; then
    body="$(tr -d '\r' <"$PR_CHECK_DESCRIPTION")"
  else
    fail "there is no description file $PR_CHECK_DESCRIPTION"
    body=""
  fi
fi
if [ -z "$body" ]; then
  [ -z "$pull" ] || fail "the pull request has no description"
else
  # Its form. A commit that changes no file is a claim, whose form is the task.
  claim=""
  [ -z "$base" ] || ! git diff --quiet "$base" HEAD || claim=yes
  given="$(mktemp)"
  printf '%s\n' "$body" >"$given"
  test=forms::the_description_given_has_the_form
  if [ -n "${PR_CHECK_FORM:-}" ]; then
    run=("$PR_CHECK_FORM")
  else
    run=(cargo test --quiet --locked --manifest-path "$scripts/../Cargo.toml" --test repository --)
  fi
  read_form="$(PR_CHECK_TASK="$(task_of HEAD)" PR_CHECK_CLAIM="$claim" PR_CHECK_FORM_IN="$given" "${run[@]}" --ignored --exact --nocapture "$test" 2>&1)"
  rm -f "$given"
  # What it found of a kind, a line each.
  said() { sed -n "s/^form: $1: //p" <<<"$read_form"; }
  if grep -qx 'form: read' <<<"$read_form"; then
    echo "description: words: $(said words)"
  else
    not_checked "the description's form: $test did not run"
  fi
  while IFS= read -r problem; do
    [ -z "$problem" ] || fail "the description: $problem"
  done <<<"$(said problem)"
  # What a draft may hold and a ready pull request may not.
  unfinished() {
    if [ -n "$ready" ]; then
      fail "the description: $1, and the pull request is out of draft"
    else
      echo "not ready for review: $1"
    fi
  }
  while IFS= read -r open; do
    [ -z "$open" ] || unfinished "$open"
  done <<<"$(said open)"
  if [ -n "$base" ] && [ -z "$claim" ]; then
    if ! changed="$(git -c core.quotePath=false diff --name-only --no-renames "$base" HEAD)"; then
      not_checked "the paths in \`changes\`: git could not list the commit's"
    else
      # A path is a file, or a directory with its last slash.
      while IFS= read -r path; do
        [ -z "$path" ] || awk -v path="$path" '
          $0 == path || (path ~ /\/$/ && index($0, path) == 1) { seen = 1 }
          END { exit !seen }' <<<"$changed" ||
          unfinished "\`changes\` names $path, which the commit leaves alone"
      done <<<"$(said path)"
    fi
  fi
  report_text_problems description "$(said text)"
fi

# The new tasks a rebase renumbered: each new number is past main's, and the
# description holds no old one but in a pair, which says a task was renumbered.
olds=""
for pair in ${PR_CHECK_RENUMBERED:-}; do
  if ! [[ $pair =~ ^([A-Z][A-Z0-9]*)-T[0-9]{3}=([A-Z][A-Z0-9]*)-T[0-9]{3}$ ]] ||
    [ "${BASH_REMATCH[1]}" != "${BASH_REMATCH[2]}" ]; then
    fail "PR_CHECK_RENUMBERED holds \`$pair\`, not \`CRL-T012=CRL-T013\`"
    continue
  fi
  olds+="${olds:+|}${pair%=*}"
  [ -n "$base" ] || continue
  if ! next="$(git show "$base:TODO.md" 2>/dev/null | sed -nE "s/^\\| \`${pair%%-*}\` \\| \`([^\`]*)\`.*/\\1/p")"; then
    not_checked "main's next number, for $pair: TODO.md could not be read"
  elif [[ ${pair#*=} < $next ]]; then
    fail "$pair takes a number that main has"
  fi
done
if [ -n "$olds" ] && [ -z "$body" ]; then
  not_checked "the description, for a renumbered task's old number: none was read"
elif [ -n "$olds" ]; then
  if ! again="$(sed -E 's/[A-Z][A-Z0-9]*-T[0-9]{3}=[A-Z][A-Z0-9]*-T[0-9]{3}//g' <<<"$body" |
    found -oiE "($olds)([^0-9]|\$)" | tr '\n' ' ')"; then
    not_checked "the description, for a renumbered task's old number: a tool failed"
  elif [ -n "$again" ]; then
    fail "the description holds the old number of a renumbered task (call main's task \"main's entry\"): $again"
  fi
fi

# What the rebase from the commit $1 changed: facts for the session, which
# judges them (pr-maintenance, "Rebase"). git merges that commit with the
# new base once more, and what differs in the head was solved or edited by
# hand. Fails when git or a tool gives no answer.
rebase_facts() {
  local old="$1" from merge tree conflict by_hand was path status=0
  from="$(git merge-base "$base" "$old")" || return 1
  if [ "$from" = "$base" ]; then
    # Such as the head itself, against which nothing would be by hand.
    fail "PR_CHECK_REBASED_FROM names $old, which stands on $base already: name the head before the rebase"
    return 0
  fi
  merge="$(own_merge --name-only --no-messages "$base" "$old")" || status=$?
  [ "$status" -le 1 ] || return 1
  tree="${merge%%$'\n'*}"
  conflict="${merge#"$tree"}"
  by_hand="$(git diff-tree -r --name-only "$tree" HEAD)" || return 1
  echo "rebase: from $old onto $base"
  while IFS= read -r path; do
    echo "rebase: in conflict: ${path:-nothing}"
  done <<<"${conflict#$'\n'}"
  while IFS= read -r path; do
    echo "rebase: by hand: ${path:-nothing}"
  done <<<"$by_hand"
  was="$(git log -1 --format=%B "$old")" || return 1
  if [ "$was" != "$message" ]; then
    echo "rebase: the message changed:"
    diff <(printf '%s\n' "$was") <(printf '%s\n' "$message") || [ $? = 1 ] || return 1
  fi
  [ -n "$by_hand" ] || return 0
  echo "rebase: read this whole, from git's own merge to the head:"
  git diff-tree -r -p "$tree" HEAD
}
if [ -n "${PR_CHECK_REBASED_FROM:-}" ]; then
  if ! old="$(git rev-parse --quiet --verify "$PR_CHECK_REBASED_FROM^{commit}")"; then
    fail "PR_CHECK_REBASED_FROM names no commit here: \`git fetch origin $PR_CHECK_REBASED_FROM\` with its full ID"
  elif [ -n "$base" ]; then
    rebase_facts "$old" ||
      not_checked "the rebase from $old: git or a tool gave no answer (a git older than 2.38, or a clone without the history)"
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
