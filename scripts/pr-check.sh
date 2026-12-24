#!/usr/bin/env bash
# BUILD-T033: the checks of a branch's commit and pull request that a script
# can make, run before each push (`make pr-check`, docs/testing.md "Checks
# before a push").
#
# Usage: scripts/pr-check.sh
#
# The commit: one on main, which is fetched; a subject in the form of a
# title; no message line that starts with `#`. Its risk class (DOC-T040;
# docs/glossary.md, "risk class"): high unless its task's scope says
# `risk: "low: ..."` or, once the commit deletes the task's document, its
# message says `Risk: low`; with no task, low unless it changes a decision index
# or the claims file; and high in every case when it changes a path listed
# under "The risk class" below, or deletes a task's document whose scope on
# main does not say low. Main is the ancestor of a high-risk
# commit; a low-risk one that main has moved past merges with it without a
# conflict. The text of the
# message and of the description: no `snake_case` name in the message that
# only Markdown writes or nothing does, no count of tests, cases or fixtures
# with no command on its line, no field over five lines but a list. The pull
# request: its title is the subject, and its verdict report was made from
# what the head holds; and it holds the scope of the subject's task once the
# commit holds no document of it, and of another task whose document the commit
# deletes while main has it claimed, not answered or unread, by the rules of
# `tests/repository/harness.rs`. The changelog, which merges by union
# (BUILD-T034): no section main has as released gains an entry, and a commit
# that adds a release leaves none under "Unreleased"; an entry main took out or
# reworded is named, and what the commit changes there printed, and neither
# fails anything. Once a pull request is open, one line there ends with its
# number, under the group of its title's type and with its scope (DOC-T057).
#
# The title and the description are those of the branch's open pull request.
# PR_CHECK_DESCRIPTION names a file to read as the description in its place,
# before it is sent. PR_CHECK_ROOT names another tree and PR_CHECK_GH another
# program to run as `gh`. PR_CHECK_SCOPE names a program to run in place of
# cargo's build of the repository tests. The script's test uses all four.
#
# PR_CHECK_REBASED_FROM names the head before a rebase that may be list-only
# (DOC-T042, DOC-T060). The script then makes that rebase again, in a
# repository of its own, and prints each reason it finds for a review round, or
# that it found none, which is no proof: the session judges (review-loop,
# "Stop").
# PR_CHECK_RENUMBERED holds the new tasks renumbered in it,
# `CRL-T012=CRL-T013`, a blank between. A round that is due is no failure.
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

# The risk class. What makes a commit high by its paths alone: product code
# and what else `scripts/verdict-inputs.sh` lists, an AGENTS.md, CLAUDE.md
# or CLAUDE.local.md and all of a `.claude/` in any directory (the skills,
# and settings that can add hooks and permissions; a session reads nested
# ones too), and a checking script (docs/glossary.md): `scripts/`,
# the repository checks, the manifest test, a makefile, all of `.github/`,
# Cargo's configuration, the toolchain file, Clippy's and rustfmt's
# configuration, a build script and the detached crates. A rename counts
# under both of its names, and a symbolic link the commit adds, changes or
# removes makes it high wherever it is: it can stand for one of these paths.
high_paths='^(engine/src/|src/|engine/Cargo\.toml$|Cargo\.toml$|Cargo\.lock$|tests/cases\.json$|tests/cases\.schema\.json$|tests/fixtures/|tests/spec\.rs$|tests/common/|(.*/)?AGENTS\.md$|(.*/)?CLAUDE(\.local)?\.md$|(.*/)?\.claude/|scripts/|tests/repository/|tests/repository\.rs$|tests/manifest\.rs$|Makefile$|GNUmakefile$|makefile$|\.github/|\.cargo/|build\.rs$|.*/build\.rs$|(.*/)?rust-toolchain(\.toml)?$|(.*/)?\.?clippy\.toml$|(.*/)?\.?rustfmt\.toml$|fuzz/|limbo/|pkits/)'
# The block of the scope in a text on stdin, a task's document or a
# description, under the heading $1, and the `risk` it gives.
scope_of() {
  awk -v heading="${1:-## Task scope}" '
    { line = $0; sub(/[ \t\r]+$/, "", line) }
    line == heading { at = 1; next }
    at == 1 && line == "```yaml" { at = 2; next }
    at == 2 && line == "```" { exit }
    at == 2 { print line }'
}
scope_risk() { scope_of "${1:-}" | sed -nE '/^risk: "(low|high): /{ s/^risk: "([a-z]+): .*$/\1/p; q; }'; }
# The class a commit's message gives: its one `Risk:` line, `Risk: low` or
# `Risk: high`, the last line before the attribution lines (`Word-Word: ...`).
# Nothing when it has two, or one in another place, such as a sentence's.
message_risk() {
  git log -1 --format=%B "$1" | awk '
    /^Risk:/ { said++ }
    /^[ \t]*$/ || /^[A-Za-z]+(-[A-Za-z]+)+: / { next }
    { last = $0 }
    END { if (said == 1 && last ~ /^Risk: (low|high)$/) print substr(last, 7) }'
}
# The task a commit's subject names, and the path of a task's document.
task_of() { git log -1 --format=%s "$1" | sed -nE 's/^[a-z]+\([a-z0-9]+\): ([A-Z][A-Z0-9]*-T[0-9]{3}) .*$/\1/p'; }
document_of() { echo "docs/tasks/$(tr '[:upper:]' '[:lower:]' <<<"$1").md"; }
# Whether the commit $1 lacks the file $2: 0 it does, 1 it holds it, 2 git did
# not say.
lacks() {
  local listed
  listed="$(git ls-tree --name-only "$1" -- "$2" 2>/dev/null)" || return 2
  [ -z "$listed" ]
}
# The decision indexes the table of docs/decisions.md links, as a commit
# holds it.
indexes_of() {
  git show "$1:docs/decisions.md" 2>/dev/null |
    sed -nE 's/^\| `[A-Z0-9]+-` \| \[[^]]*\]\(([^)#]+)[)#].*$/docs\/\1/p'
}
# What grep prints, none where nothing matches; a grep that fails gives no
# answer and fails.
found() { grep "$@" || [ $? -eq 1 ]; }
# A heading that reads as the scope's, whether or not `scope_of` reads it.
scope_heading='^[[:space:]]*#+[^[:alnum:]]*task[^[:alnum:]]+scope'
# The risk class of the commit $2 on the commit $1, in `risk`, with the reason
# in `because` and the path that makes it high whatever its scope says in
# `floor`.
risk_of() {
  local task listed raw document indexes entry held headed class low
  risk=high
  because="its task's scope does not say low"
  # What the commit changes, as git holds it, two lines a file: its modes
  # and then its path. `-z` leaves a name outside ASCII unquoted. Every
  # line that is no line of modes is read as a path, so a name that holds a
  # line break hides none after it. A list git could not make is no list of
  # nothing: the commit stays high and the check is not a pass.
  task="$(task_of "$2")"
  listed=yes
  raw="$(git diff --raw --no-renames -z "$1" "$2" | tr '\0' '\n')" || listed=""
  changed="$(found -vE '^:[0-7]{6} [0-7]{6} [0-9a-f]+ [0-9a-f]+ [A-Z]$' <<<"$raw")" || listed=""
  floor="$(found -m 1 -E "$high_paths" <<<"$changed")" || listed=""
  # The symbolic links among them: mode 120000 before the commit or after.
  links="$(awk '/^:120000 [0-7]+ [0-9a-f]+ [0-9a-f]+ [A-Z]$/ || /^:[0-7]+ 120000 [0-9a-f]+ [0-9a-f]+ [A-Z]$/ { getline; print }' <<<"$raw")" || listed=""
  # The tasks' documents it deletes.
  deleted="$(git diff --name-only --no-renames --diff-filter=D -z "$1" "$2" -- docs/tasks |
    while IFS= read -r -d '' document; do
      if [[ $document =~ ^docs/tasks/[a-z0-9]+-t[0-9]{3}\.md$ ]]; then echo "$document"; fi
    done)" || listed=""
  if [ -z "$listed" ]; then
    not_checked "the risk class: the paths the commit changes could not be listed"
    changed=""
    floor=""
    links=""
    deleted=""
    because="the paths it changes could not be listed"
  elif [ -n "$task" ]; then
    document="$(document_of "$task")"
    if [ "$(git show "$2:$document" 2>/dev/null | scope_risk)" = low ]; then
      risk=low
      because="the scope in $document says so"
      low="the scope in $document says \`risk: \"low: ...\"\`"
    elif lacks "$2" "$document" && [ "$(message_risk "$2")" = low ]; then
      risk=low
      because="its message says so, and the commit holds no $document"
      low="the message says \`Risk: low\`"
    fi
  else
    # No task and so no scope: an acceptance entry cannot be told from
    # another, so a decision index or the claims file makes it high. The
    # indexes are those listed before the commit or by it; none listed is
    # no reason to call it low.
    indexes="$({
      indexes_of "$1"
      indexes_of "$2"
    } | sort -u)"
    if ! entry="$(found -m 1 -xF -e tests/decision-claims.json -e "${indexes:-tests/decision-claims.json}" <<<"$changed")"; then
      not_checked "the risk class: whether the commit changes a decision index could not be read"
      entry="what could not be read"
    fi
    if [ -z "$indexes" ]; then
      because="it has no task and docs/decisions.md lists no index"
    elif [ -n "$entry" ]; then
      because="it has no task and changes $entry"
    else
      risk=low
      because="it has no task and changes no decision index"
    fi
  fi
  # A document it deletes keeps the class its scope had before the commit,
  # high when that scope gave none or was not read as one; one with no "task
  # scope" heading in any form gives no class.
  for document in $deleted; do
    if ! held="$(git show "$1:$document" 2>/dev/null)" ||
      ! headed="$(found -m 1 -iE "$scope_heading" <<<"$held")"; then
      not_checked "the risk class: $document could not be read as it was"
      risk=high
      because="the scope of $document, which it deletes, was not read"
    elif [ -n "$headed" ]; then
      class="$(scope_risk <<<"$held")"
      [ "$class" != low ] || continue
      class="${class:-high, as it gives no class}"
      [ "$risk" = high ] || [ -z "$task" ] ||
        fail "$low, and the commit deletes $document, whose scope on main is $class, which makes it high risk (docs/glossary.md, \"risk class\")"
      risk=high
      because="the scope of $document, which it deletes, is $class"
    fi
  done
  [ -n "$floor" ] || [ -z "$links" ] || floor="the symbolic link $(head -n 1 <<<"$links")"
  [ -n "$floor" ] || return 0
  [ "$risk" = high ] || [ -z "$task" ] ||
    fail "$low, and the commit changes $floor, which makes it high risk (docs/glossary.md, \"risk class\")"
  risk=high
  because="it changes $floor"
}
risk=high
base=""
deleted=""
if ! git rev-parse --quiet --verify origin/main >/dev/null; then
  : # Said above: there is nothing to compare with.
elif base="$(git merge-base origin/main HEAD 2>/dev/null)"; then
  risk_of "$base" HEAD
  echo "risk class: $risk ($because)"
  if ! git merge-base --is-ancestor origin/main HEAD; then
    if [ "$risk" = high ]; then
      fail "main has moved: origin/main is no ancestor of HEAD; rebase on it"
    elif git merge-tree --write-tree origin/main HEAD >/dev/null 2>&1; then
      echo "main has moved; a low-risk commit that git merges with it is not rebased, unless GitHub reports a conflict (it need not merge by union, as git does here)"
    else
      fail "main has moved and git does not merge the commit with it (a conflict, or a git older than 2.38); rebase on it"
    fi
  fi
else
  # No commit shared with main: an unrelated history, or a clone too
  # shallow to hold one.
  echo "risk class: high (it shares no commit with origin/main)"
  fail "main has moved: origin/main is no ancestor of HEAD; rebase on it"
fi

# The changelog. A union merge reports no conflict, so a rebase past a release
# leaves the commit's entry under it, and one past an entry that main took out
# or reworded brings the old one back beside the commit's own.
changelog_of() { git show "$1:CHANGELOG.md" 2>/dev/null | tr -d '\000'; }
# The first line of each entry, after its section's heading and a tab.
changelog_entries() {
  changelog_of "$1" |
    awk '/^## / { section = $0 } section != "" && /^- / { print section "\t" $0 }'
}
if [ -n "$base" ]; then
  mains_entries="$(changelog_entries "$base")"
  our_entries="$(changelog_entries HEAD)"
  while IFS= read -r section; do
    [ "$(cut -f 1 <<<"$our_entries" | grep -cxF -e "$section")" -le "$(cut -f 1 <<<"$mains_entries" | grep -cxF -e "$section")" ] ||
      fail "CHANGELOG.md has more entries under \"$section\" than main; a new one goes under \"## Unreleased\""
  done < <(cut -f 1 <<<"$mains_entries" | sort -u | grep -vxF -e "## Unreleased" -e "")
  # The commit that releases: what main added since is in the release too.
  # It has a section more: a heading alone may be corrected.
  if [ "$(changelog_of HEAD | grep -c '^## ')" -gt "$(changelog_of "$base" | grep -c '^## ')" ] &&
    grep -qxF "## Unreleased" <<<"$(cut -f 1 <<<"$our_entries")"; then
    fail "CHANGELOG.md gains a release and has entries under \"## Unreleased\": move them into it, as main may have added them since"
  fi
  while IFS= read -r entry; do
    [ -z "$(git log -1 --format=%h -S"$entry" "$base" -- CHANGELOG.md)" ] ||
      echo "main had this changelog entry and took it out or reworded it: $entry"
  done < <(cut -f 2- <<<"$our_entries" | grep -vxF -f <(cut -f 2- <<<"$mains_entries") -e "")
  # What no check above sees, such as a line this commit took out or reworded
  # and the merge kept, is for the session to read.
  changelog_lines="$(git diff --no-color --no-ext-diff --text -U0 "$base" HEAD -- CHANGELOG.md | tr -d '\000' | sed -n '/^@@/,$p' | grep -v '^@@')"
  [ -z "$changelog_lines" ] ||
    printf '%s\n' "read what the commit changes in CHANGELOG.md, which merges by union:" "$changelog_lines"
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
    mode == "message" && /^(Entries|Cases|Owner|Also finishes|Follow-ups|Risk):/ {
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
  # Its line in the changelog, which ends with its number. The form of every
  # line is the repository test's (tests/repository/tasks.rs).
  number="$(head -n 1 <<<"$pull")"
  case $subject in
  feat[\(:]*) group="### Features" ;;
  fix[\(:]*) group="### Fixes" ;;
  *) group="### Others" ;;
  esac
  if ! lacks HEAD CHANGELOG.md; then
    # The group of each line of its own, and "another scope" for one whose
    # scope is not the title's.
    own="$(changelog_of HEAD | awk -v end="(#$number)" -v named="${scope:+- **$scope:** }" '
      /^#/ { group = $0 }
      substr($0, length($0) - length(end) + 1) == end {
        right = named == "" ? !/^- \*\*/ : index($0, named) == 1
        print group (right ? "" : " with another scope")
      }')"
    if [ -z "$own" ]; then
      fail "CHANGELOG.md has no line that ends with (#$number), the pull request's: add it under \"$group\" of \"## Unreleased\" or, for the pull request that makes a release, of that release"
    elif [ "$own" != "$group" ]; then
      fail "CHANGELOG.md does not have one line that ends with (#$number) under \"$group\" with the title's scope, or none where it has none, but under: $(paste -sd , - <<<"$own")"
    fi
  fi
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
      fail "the verdict report names no inputs; take it out of the description, push, and paste the report CI makes for the head (pr-maintenance, \"Title and description\")"
    elif ! current="$("$scripts/verdict-inputs.sh" "$root" HEAD)"; then
      not_checked "the verdict report: the head's inputs could not be listed"
    elif grep -qvxF -e "$current" <<<"$reported"; then
      fail "the verdict report was made from other inputs than the head's (an uncommitted file under them counts); take it out of the description, push, and paste the report CI makes for the head (pr-maintenance, \"Title and description\")"
    fi
  fi
fi

# The scopes the description must hold, since no document does: under "## Task
# scope" that of the subject's task, whose class the message gives too, so that
# an edit of the description does not change it; under "## Task scope: <ID>"
# that of each other task whose document the commit deletes while its scope is
# still claimed or not answered, or cannot be read. They are read by the rules for a finished
# task's.
task="$(task_of HEAD)"
scoped=""
unread_scopes=""
said=""
if [ -n "$task" ]; then
  absent=0
  lacks HEAD "$(document_of "$task")" || absent=$?
  if [ "$absent" = 2 ]; then
    not_checked "the scope of $task: git did not say whether the commit holds its document"
  elif [ "$absent" = 0 ]; then
    scoped="$task"
    said="$(message_risk HEAD)"
    [ -n "$said" ] ||
      fail "the message has no one line \`Risk: low\` or \`Risk: high\` right before the attribution lines, and the commit holds no document of $task"
  fi
fi
for document in $deleted; do
  id="$(basename "$document" .md | tr '[:lower:]' '[:upper:]')"
  [ "$id" != "$task" ] || continue
  held="$(git show "$base:$document" 2>/dev/null)"
  block="$(scope_of <<<"$held")"
  # YAML may fold the line anywhere in "not answered: <the question>".
  unfinished="$(sed 's/^claimed:/not answered:/' <<<"$block" | tr -s '[:space:]' ' ' | grep -o 'not answered:')"
  if [ -z "$block" ]; then
    unfinished="$(found -m 1 -iE "$scope_heading" <<<"$held")"
    [ -z "$unfinished" ] || unread_scopes+=" $id"
  fi
  [ -z "$unfinished" ] || scoped+=" $id"
done
for id in $scoped; do
  if [ -z "$body" ]; then
    not_checked "the scope of $id: the commit holds no document of it and there is no description to read"
    continue
  fi
  heading="## Task scope"
  [ "$id" = "$task" ] || heading+=": $id"
  given="$(mktemp)"
  printf '%s\n' "$body" >"$given"
  test=harness::the_scope_a_description_holds_is_a_finished_tasks
  if [ -n "${PR_CHECK_SCOPE:-}" ]; then
    run=("$PR_CHECK_SCOPE")
  else
    run=(cargo test --quiet --locked --manifest-path "$scripts/../Cargo.toml" --test repository --)
  fi
  read_scope="$(PR_CHECK_TASK="$id" PR_CHECK_HEADING="$heading" PR_CHECK_SCOPE_IN="$given" "${run[@]}" --ignored --exact --nocapture "$test" 2>&1)"
  rm -f "$given"
  if ! grep -qx 'scope: read' <<<"$read_scope"; then
    not_checked "the scope of $id in the description: $test did not run"
  fi
  why=""
  [[ " $unread_scopes " != *" $id "* ]] || why=" (the scope of $(document_of "$id") on main could not be read)"
  while IFS= read -r problem; do
    fail "the description: ${problem#scope: problem: }$why"
  done < <(grep '^scope: problem: ' <<<"$read_scope")
  class="$(scope_risk "$heading" <<<"$body")"
  if [ "$id" != "$task" ]; then
    [ "$risk" = high ] || [ "$class" != high ] ||
      fail "the scope of $id in the description says high, and the commit is not high risk: give its own task's scope and message that class"
  elif [ -n "$said" ] && [ "${class:-high}" != "$said" ]; then
    fail "the message says \`Risk: $said\` and the scope in the description says ${class:-high}"
  fi
done

# Reasons for a review round after a rebase (docs/glossary.md, "list-only
# rebase"; DOC-T042, and DOC-T060 for a high-risk commit). A veto and no
# verdict: the session judges, and what is found here can only add a round. git
# merges the commit before the rebase, its new tasks renumbered, with the new
# base once more. The lists aside, the head must be that merge, and a high-risk
# commit's patch the one it was; in the lists it must change the same items.
reasons=""
reason() { reasons+="rebase: a review round is due: $1"$'\n'; }
# Runs a command of which a status above $1 is no answer. The mark that all
# was answered is then taken away, which a full disk does not prevent.
ran() {
  local most="$1" status=0
  shift
  "$@" 2>/dev/null || status=$?
  [ "$status" -le "$most" ] || rm -f "$scratch/answered"
  return "$status"
}
# git on a repository of its own that has this one's objects: no setting,
# attribute or variable of the caller's reaches it, and it writes there.
ask() {
  local most="$1"
  shift
  ran "$most" env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1 \
    GIT_DIR="$scratch/repository" git -c user.name=pr-check -c user.email=pr-check "$@"
}
patch() { ask 0 diff --text --no-renames "$@"; }
# The IDs of the patch from one commit to another: its lines, those around them
# included, and not where in a file they stand. A file the commit moves is
# compared with the one it was, and how alike git finds the two is in the ID.
# git reads a line up to a NUL byte, so another byte stands for that: one for
# the first ID and another for the second, since a file may hold either itself.
patch_id() {
  local byte
  for byte in '\001' '\002'; do
    patch -U3 --find-renames "$1" "$2" | ran 0 tr '\000' "$byte" >"$scratch/patch"
    ask 0 patch-id --verbatim <"$scratch/patch"
  done
}
names() { ask 0 diff --name-only -z "$@" | ran 0 tr '\0' '\n'; }
# The file $2 on stdin: its list, an item a line (`items`), or all but its list
# (`rest`). A changelog item is an entry or a heading with the lines under it,
# but not the blank ones after. In TODO.md each row of the number table is one;
# for the scope of a renumbered task its entries from that number on are, main's
# among them, and its row is neither.
lists() {
  ran 0 awk -v want="$1" -v path="$2" -v olds="$olds" '
    function put(text) { if (want == "items") print text }
    function flush() { if (item != "") put(item); item = "" }
    function add(text) {
      if (text ~ /^[ \t\r]*$/) { gap++; return }
      for (; gap > 0; gap--) if (item != "") item = item sep
      item = item == "" ? text : item sep text
    }
    # Whether a renumbered task has the scope of this ID, and, unless any
    # number will do, one no higher.
    function moved(id, any,   i) {
      for (i = 1; i <= n; i++)
        if (index(id, substr(old[i], 1, index(old[i], "-"))) == 1 && (any || id >= old[i])) return 1
      return 0
    }
    BEGIN { sep = sprintf("%c", 2); n = split(olds, old, " ") }
    path ~ /^milestones\/[^\/]*\.txt$/ { put($0); next }
    path == "CHANGELOG.md" && /^## / { flush(); inside = ($0 ~ /^## Unreleased[ \t]*$/) }
    path == "CHANGELOG.md" && inside && !/^## / { if (/^(- |#)/) flush(); add($0); next }
    path == "TODO.md" {
      if (/^#/) table = ($0 ~ /^### Next task numbers[ \t]*$/)
      if (/^(- |#|[ \t]*$)/) { flush(); entry = 0 }
      if (split($0, part, "`") > 2 && table && part[1] == "| ") {
        if (!moved(part[2] "-", 1)) put($0)
        next
      }
      if (/^- (\[.\] )?\*\*[A-Z][A-Z0-9]*-T[0-9][0-9][0-9]\*\*/) {
        split($0, part, /\*\*/)
        entry = moved(part[2], 0)
      }
      if (entry) { add($0); next }
    }
    want == "rest" { print }
    END { flush() }'
}
# The commit $1 written again in that repository: with the sed script $2 on
# what it changes, the names included, or, with no script, without its lists.
# The files go first, since one can take the name another leaves.
written_again() {
  local commit="$1" script="$2" path entry blob
  local -a paths=()
  ask 0 read-tree "$commit"
  while IFS= read -r -d '' path; do paths+=("$path"); done < <(
    if [ -n "$script" ]; then
      ask 0 diff --name-only --diff-filter=d -z "$commit~" "$commit"
    else
      ask 0 ls-tree --name-only -z "$commit" -- CHANGELOG.md TODO.md milestones/
    fi)
  {
    for path in "${paths[@]}"; do printf '0 %040d\t%s\0' 0 "$path"; done
    for path in "${paths[@]}"; do
      entry="$(ask 0 ls-tree "$commit" -- ":(literal)$path")"
      blob="$(ask 0 cat-file blob "$commit:$path" |
        if [ -n "$script" ]; then ran 0 sed -E "$script"; else lists rest "$path"; fi |
        ask 0 hash-object -w --stdin)"
      printf '%s %s\t%s\0' "${entry%% *}" "$blob" "$(printf '%s\n' "$path" | ran 0 sed -E "$script")"
    done
  } | ask 0 update-index -z --index-info
  ask 0 commit-tree "$(ask 0 write-tree)" -m "written again"
}
# git's merge of two commits: its tree, then the names of what is in conflict.
merged() { ask 1 merge-tree --write-tree --name-only --no-messages --merge-base="$1" "$2" "$3"; }
# The items of the file $3 that only one of two commits has.
items() { ask 0 cat-file blob "$1:$2" | lists items "$2" | ran 0 sort; }
moved_items() { ran 0 comm -3 <(items "$1" "$3") <(items "$2" "$3"); }
# The next number of the pair $2's scope in the number table of the commit $1.
next_of() { ask 0 cat-file blob "$1:TODO.md" | ran 0 sed -nE "s/^\\| \`${2%%-*}\` \\| \`([^\`]*)\`.*/\\1/p"; }
# Where the ID $2 stands whole in what the commit $1 adds: its lines and its
# message.
added() {
  {
    ask 0 log -1 --format=%B "$1"
    patch -U0 "$1~" "$1" | ran 0 sed -n '/^+/p'
  } | ran 1 grep -oE "$2([^0-9]|\$)"
}
rebase_reasons() {
  local old="$1" made was tree path pair next again
  local old_rest base_rest made_rest head_rest
  if [ "$(ask 128 rev-parse --verify "$old~")" != "$(ask 1 merge-base "$main_head" "$old")" ]; then
    reason "$old was not one commit on main"
    return
  elif [ "$(ask 0 rev-parse "$old~")" = "$base" ] || ! ask 1 merge-base --is-ancestor "$old~" "$base"; then
    reason "it is no rebase onto a later main"
    return
  fi
  made="$old"
  [ -z "$renumber" ] || made="$(written_again "$old" "$renumber")"
  # A tree that a partial clone lacks is an empty one to git's merge.
  for tree in "$old~" "$base" "$made"; do ask 0 ls-tree -r "$tree" >/dev/null; done
  merge="$(merged "$old~" "$base" "$made")"
  conflict="$(printf '%s\n' "$merge" | ran 0 sed 1d | ran 0 tr '\n' ' ')"
  # Read apart from the head's; nothing when a list for it could not be made.
  was="$(unread=0; risk_of "$old~" "$old" >/dev/null; [ "$unread" -ne 0 ] || echo "$risk")"
  # A low-risk commit is rebased only for a conflict. A high-risk one is
  # rebased without one too, and may come out unchanged (review-loop, "Stop").
  if [ -z "$conflict" ]; then
    [ "$was $risk" != "low low" ] || return
    # A patch ID does not say where a line stands: git's merge does.
    if [ "${merge%%$'\n'*}" = "$(ask 0 rev-parse "$head^{tree}")" ] &&
      [ "$(patch_id "$old~" "$old")" = "$(patch_id "$base" "$head")" ] &&
      [ "$(ask 0 log -1 --format=%B "$old")" = "$message" ]; then return; fi
  fi
  compared=yes
  [ "$was" = "$risk" ] || reason "the risk class changed: $old was ${was:-not read}, the commit is $risk"
  [ -z "$({ patch -U999999 "$old~" "$old"; patch -U999999 "$base" "$head"; } | ran 0 tr -dc '\000' | ran 0 tr '\000' 0)" ] ||
    reason "a file the commit changes holds a NUL byte"
  [ "$(ask 0 log -1 --format=%B "$old" | ran 0 sed -E "$renumber")" = "$message" ] || reason "the message changed"
  if [ -n "$renumber" ]; then
    # `lists` leaves the row of a pair's scope and its entries from the old ID
    # on out of the comparison, so a pair must be of a new task.
    for pair in $PR_CHECK_RENUMBERED; do
      next="$(next_of "$old~" "$pair")"
      ! [[ ${pair%=*} < $next ]] || reason "$pair renumbers a task that main had"
      next="$(next_of "$base" "$pair")"
      ! [[ ${pair#*=} < $next ]] || reason "$pair takes a number that main has"
      [ -n "$(added "$old" "${pair%=*}")" ] || reason "${pair%=*} stands nowhere in what $old adds"
      [ -n "$(added "$head" "${pair#*=}")" ] || reason "${pair#*=} stands nowhere in what $head adds"
    done
    [ -n "$body" ] || not_checked "the description, for a renumbered task's old number: none was read"
    # A pair says that a task was renumbered, now or before.
    again="$(printf '%s\n' "$body" | ran 0 sed -E 's/[A-Z][A-Z0-9]*-T[0-9]{3}=[A-Z][A-Z0-9]*-T[0-9]{3}//g' |
      ran 1 grep -oiE "($ids)([^0-9]|\$)" | ran 0 tr '\n' ' ')"
    [ -z "$again" ] || reason "the description holds the number of a renumbered task: $again"
  fi
  # Without the lists, the head is what git makes with no conflict.
  old_rest="$(written_again "$old~" "")"
  base_rest="$(written_again "$base" "")"
  made_rest="$(written_again "$made" "")"
  head_rest="$(written_again "$head" "")"
  tree="$(merged "$old_rest" "$base_rest" "$made_rest")"
  while IFS= read -r path; do
    [ -z "$path" ] || reason "$path was in conflict or is not as git merges it, the lists aside"
  done < <({
    printf '%s\n' "$tree" | ran 0 sed 1d
    names "${tree%%$'\n'*}" "$head_rest"
  } | ran 0 sort -u)
  # git's merge may still have changed the lines around a high-risk commit's.
  [ "$risk" = low ] || [ "$(patch_id "$old_rest" "$made_rest")" = "$(patch_id "$base_rest" "$head_rest")" ] ||
    reason "the high-risk commit's patch changed, the lists aside: for example, main changed a line beside one of its own, or took one"
  while IFS= read -r path; do
    [ "$(moved_items "$old~" "$made" "$path")" = "$(moved_items "$base" "$head" "$path")" ] ||
      reason "the commit does not change the items of $path it changed before: one was lost, added, edited or split"
  done < <({
    names "$old~" "$made"
    names "$base" "$head"
  } | ran 1 grep -E '^(CHANGELOG\.md|TODO\.md|milestones/[^/]*\.txt)$' | ran 0 sort -u)
  # What was put together by hand. With no reason it is in the lists alone.
  by_hand="$(patch "${merge%%$'\n'*}" "$head")"
}
olds=" " news=" " ids="" conflict="" compared="" by_hand="" merge=""
renumber="" # A sed script: each old ID to its new one, where it stands whole.
for pair in ${PR_CHECK_RENUMBERED:-}; do
  if [[ $pair =~ ^([A-Z][A-Z0-9]*)-T[0-9]{3}=([A-Z][A-Z0-9]*)-T[0-9]{3}$ ]] &&
    [ "${BASH_REMATCH[1]}" = "${BASH_REMATCH[2]}" ] &&
    [[ $olds != *" ${pair%=*} "* && $news != *" ${pair#*=} "* ]]; then
    olds+="${pair%=*} "
    news+="${pair#*=} "
    ids+="${ids:+|}${pair%=*}"
    for pair in "$pair" "$(tr '[:upper:]' '[:lower:]' <<<"$pair")"; do
      renumber+="s/${pair%=*}([^0-9]|\$)/${pair#*=}\\1/g;"
    done
  else
    fail "PR_CHECK_RENUMBERED holds \`$pair\`, not \`CRL-T012=CRL-T013\` with each ID once on its side"
  fi
done
if [ -n "${PR_CHECK_REBASED_FROM:-}" ]; then
  scratch="$(mktemp -d)" || exit 1
  trap 'rm -rf "$scratch"' EXIT
  : >"$scratch/answered"
  if ! old="$(git rev-parse --quiet --verify "$PR_CHECK_REBASED_FROM^{commit}")"; then
    fail "PR_CHECK_REBASED_FROM names no commit here: \`git fetch origin $PR_CHECK_REBASED_FROM\` with its full ID"
  elif [ -n "$base" ] && [ "$failures" -eq 0 ]; then
    head="$(git rev-parse HEAD)" main_head="$(git rev-parse origin/main)"
    ask 0 init --quiet --bare --template= "$scratch/repository"
    git rev-parse --path-format=absolute --git-path objects >"$scratch/repository/objects/info/alternates"
    rebase_reasons "$old"
    [ -e "$scratch/answered" ] ||
      not_checked "the rebase from $old: git or a tool gave no answer (a git before 2.40, a partial clone, or a changed milestone file that one of the commits does not have)"
  fi
  if [ "$failures" -gt 0 ] || [ "$unread" -ne 0 ]; then
    reason "a check above failed or could not run"
  fi
  if [ -n "$reasons" ]; then
    printf '%s' "$reasons"
  elif [ -z "$compared" ]; then
    echo "rebase: git reports no conflict between $old and $base, and the commit was and is low risk or its patch and message are unchanged, so the rule for a list-only rebase does not apply"
  else
    conflict="${conflict% }"
    echo "rebase: this check found no reason for a round: from $old onto $base; in conflict: ${conflict:-nothing}; renumbered: ${PR_CHECK_RENUMBERED:-nothing}"
    echo "rebase: read what was put together by hand in the lists, from git's own merge to the head:"
    printf '%s\n' "$by_hand"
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
