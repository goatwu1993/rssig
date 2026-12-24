#!/usr/bin/env bash
# Where a milestone stands, computed from the tree.
#
# Usage: bash scripts/status.sh [VERSION]      (bash, not sh; `make status`)
#
# With no VERSION, every milestone under milestones/ whose release task is
# still open. It reads milestones/<VERSION>.txt, TODO.md and the "Task scope"
# block of docs/tasks/<id>.md, and prints done / total of the required tasks
# and the open ones by what holds each. The release task counts as required,
# and an `out` line counts nowhere. A task is done when TODO.md holds no open
# entry for it. Nothing here is counted by hand.
#
# What holds an open task, first that applies:
#   - it is the release task, which is taken when the rest is done;
#   - an open task: the `depends_on` of its task scope when it has one, else
#     each "Waits for <ID>" its entry says, the IDs up to the first colon or
#     semicolon, or the full stop that ends the sentence;
#   - the owner: "(owner decision" anywhere in its entry, however it goes on;
#   - an open pull request whose title names it, which is how work in flight
#     shows (the take-task skill opens a draft at the start);
#   - nothing: it is ready to take.
# A task of the first three kinds that a pull request also names is printed
# with the pull request, `ID(#n)`, in the list of what holds it. An `if-ready`
# task that only a pull request holds is printed so among the ready ones. An
# entry is read as one line, so a marker may wrap.
#
# "Merge turn", under the first milestone's line, names each open pull request
# out of draft with the label `merge-turn` (the pr-maintenance skill, "Merge").
#
# The pull requests need `gh` and a network. When they are not read the
# script says so and why, never nothing: the ready list may then hold tasks
# in flight. STATUS_OFFLINE=1 skips the read; STATUS_PULLS names a file to
# read them from instead, one `#<number>  <title>` a line. STATUS_ROOT names
# another tree to read and STATUS_GH another program to run as `gh`. The
# script's test uses all four.
set -euo pipefail

root="${STATUS_ROOT:-$(git rev-parse --show-toplevel)}"
todo="$root/TODO.md"
id='[A-Z][A-Z0-9]*-T[0-9]{3}'
awk_id='[A-Z][A-Z0-9]*-T[0-9][0-9][0-9]'

# A file's text without carriage returns, which awk would keep in an ID.
text() { tr -d '\r' <"$1"; }

# The open entries, one a line: `ID` and then `- [ ] **ID** type: title` with
# the lines that follow joined to it, so that a marker may wrap.
entries="$(text "$todo" | awk -v id="$awk_id" '
  function flush() { if (cur != "") print cur, body; cur = "" }
  /^- \[ \] \*\*/ {
    flush()
    match($0, id); cur = substr($0, RSTART, RLENGTH); body = $0
    next
  }
  /^(#|$)/ { flush(); next }
  cur != "" { sub(/^[ \t]+/, ""); body = body " " $0 }
  END { flush() }
')"
open_ids="$(awk '{ print $1 }' <<<"$entries")"
# Those that wait for the owner.
owner_ids="$(awk '/\(owner decision/ { print $1 }' <<<"$entries" | sort -u)"
# What each entry says it waits for, `ID DEP` a line: the IDs between each
# "Waits for" and the end of that clause.
entry_waits="$(awk -v id="$awk_id" '
  {
    rest = $0
    while ((at = index(rest, "Waits for ")) > 0) {
      rest = substr(rest, at + 10)
      clause = rest
      sub(/([:;]|[.]([ \t]|$)).*$/, "", clause)
      while (match(clause, id)) {
        print $1, substr(clause, RSTART, RLENGTH)
        clause = substr(clause, RSTART + RLENGTH)
      }
    }
  }
' <<<"$entries")"

# The open pull requests, `#<number>[ (draft)][ (merge-turn)]  <title>` a line.
pulls="" pulls_unread=""
if [ -n "${STATUS_PULLS:-}" ]; then
  pulls="$(cat "$STATUS_PULLS")"
elif [ -n "${STATUS_OFFLINE:-}" ]; then
  pulls_unread="STATUS_OFFLINE is set"
elif ! command -v "${STATUS_GH:-gh}" >/dev/null 2>&1; then
  pulls_unread="gh is not installed"
else
  slug="$({ git -C "$root" remote get-url origin 2>/dev/null || true; } |
    sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"
  pulls="$("${STATUS_GH:-gh}" api "repos/$slug/pulls?state=open&per_page=100" \
    --jq '.[] | "#\(.number)\(if .draft then " (draft)" else "" end)\(
      if any(.labels[]; .name == "merge-turn") then " (merge-turn)" else "" end)  \(.title)"' 2>/dev/null)" ||
    pulls_unread="gh could not read the pull requests of ${slug:-the repository}"
fi
# Who has the merge turn, said once.
turn="$(awk '{ sub(/  .*/, "") } !/ \(draft\)/ && / \(merge-turn\)$/ { print $1 }' <<<"$pulls" |
  paste -sd ' ' -)"
# A full page may leave a holder out.
if [ -n "$pulls_unread" ] || [ "$(grep -c '' <<<"$pulls")" -ge 100 ]; then turn="not read"; fi
turn_line="Merge turn: ${turn:-none}"
# Which pull request names each task, `ID #n` a line. An ID is a whole word:
# neither `CRL-T1300` nor `xCRL-T130` names CRL-T130.
held="$(while read -r number rest; do
  { grep -owE '[A-Z][A-Z0-9]*-T[0-9]+' <<<"$rest" || true; } | sort -u |
    sed "s/\$/ $number/"
done <<<"$pulls")"

is_open() { grep -qxF "$1" <<<"$open_ids"; }
is_owner() { grep -qxF "$1" <<<"$owner_ids"; }
# `ID`, or `ID(#n)` for each open pull request that names it.
marked() {
  printf '%s' "$1"
  awk -v task="$1" '$1 == task { printf "(%s)", $2 }' <<<"$held"
}
is_held() { [ "$(marked "$1")" != "$1" ]; }

# The open tasks a task waits for.
waits_for() {
  local doc line
  doc="$root/docs/tasks/$(tr '[:upper:]' '[:lower:]' <<<"$1").md"
  line=""
  if [ -f "$doc" ]; then
    # The block as `tests/repository/harness.rs` reads it: the ```yaml
    # fence that follows the heading, up to the fence that closes it.
    line="$(text "$doc" | awk '
      !s && /^## Task scope[ \t]*$/ { s = 1; next }
      s == 1 && /^[ \t]*$/ { next }
      s == 1 { if ($0 ~ /^```yaml[ \t]*$/) { s = 2; next } exit }
      s == 2 && /^```[ \t]*$/ { exit }
      s == 2 && /^depends_on:/ { print; exit }')"
  fi
  if [ -z "$line" ]; then
    line="$(awk -v task="$1" '$1 == task { print $2 }' <<<"$entry_waits")"
  fi
  { grep -oE "$id" <<<"$line" || true; } | sort -u | while read -r dep; do
    if is_open "$dep"; then printf '%s, ' "$dep"; fi
  done
}

list() { # a heading, then the IDs wrapped
  local heading="$1"
  shift
  [ "$#" -gt 0 ] || return 0
  printf '  %s (%d):\n' "$heading" "$#"
  printf '%s\n' "$@" | paste -sd ' ' - | fold -s -w 76 | sed 's/ *$//; s/^/    /'
}

report() {
  local file="$1" version release required if_ready
  version="$(basename "$file" .txt)"
  release="$(text "$file" | awk '$1 == "release" { print $2 }')"
  required="$(text "$file" | awk '$1 == "release" || $1 == "required" { print $2 }')"
  if_ready="$(text "$file" | awk '$1 == "if-ready" { print $2 }')"
  local total=0 done=0 deps
  local ready=() flight=() owner=() waiting=() last=() later=() later_owner=() later_waiting=()
  for task in $required; do
    total=$((total + 1))
    if ! is_open "$task"; then
      done=$((done + 1))
    elif [ "$task" = "$release" ]; then
      last+=("$(marked "$task")")
    else
      deps="$(waits_for "$task")"
      if [ -n "$deps" ]; then
        waiting+=("$(marked "$task")<-${deps%, }")
      elif is_owner "$task"; then
        owner+=("$(marked "$task")")
      elif is_held "$task"; then
        flight+=("$(marked "$task")")
      else
        ready+=("$task")
      fi
    fi
  done
  for task in $if_ready; do
    if ! is_open "$task"; then
      continue
    else
      deps="$(waits_for "$task")"
      if [ -n "$deps" ]; then
        later_waiting+=("$(marked "$task")<-${deps%, }")
      elif is_owner "$task"; then
        later_owner+=("$(marked "$task")")
      else
        later+=("$(marked "$task")")
      fi
    fi
  done
  local cells=40 filled=0 percent=0
  if [ "$total" -gt 0 ]; then
    filled=$((done * cells / total))
    percent=$((done * 100 / total))
  fi
  local bar=""
  for ((i = 0; i < cells; i++)); do
    if [ "$i" -lt "$filled" ]; then bar+="#"; else bar+="."; fi
  done
  printf '%s  [%s]  %d / %d  %d%%   (release task %s)\n' \
    "$version" "$bar" "$done" "$total" "$percent" "$release"
  if [ -n "$turn_line" ]; then printf '%s\n' "$turn_line"; turn_line=""; fi
  printf 'Required and open: %d\n' "$((total - done))"
  if [ -n "$pulls_unread" ]; then
    list "ready, unless a pull request holds it (pull requests not read)" "${ready[@]+"${ready[@]}"}"
  else
    list "ready: nothing holds it" "${ready[@]+"${ready[@]}"}"
  fi
  list "held by an open pull request" "${flight[@]+"${flight[@]}"}"
  list "waiting for the owner's decision" "${owner[@]+"${owner[@]}"}"
  list "waiting for an open task (task<-what it waits for)" "${waiting[@]+"${waiting[@]}"}"
  list "the release task, taken when the rest is done" "${last[@]+"${last[@]}"}"
  printf 'If ready and open: %d\n' \
    "$((${#later[@]} + ${#later_owner[@]} + ${#later_waiting[@]}))"
  list "ready, or held by the pull request shown" "${later[@]+"${later[@]}"}"
  list "waiting for the owner's decision" "${later_owner[@]+"${later_owner[@]}"}"
  list "waiting for an open task (task<-what it waits for)" \
    "${later_waiting[@]+"${later_waiting[@]}"}"
}

shopt -s nullglob
files=()
if [ "$#" -gt 0 ]; then
  files=("$root/milestones/$1.txt")
  [ -f "${files[0]}" ] || { echo "error: no milestones/$1.txt" >&2; exit 1; }
else
  for file in "$root"/milestones/*.txt; do
    if is_open "$(text "$file" | awk '$1 == "release" { print $2 }')"; then files+=("$file"); fi
  done
  [ "${#files[@]}" -gt 0 ] || { echo "no milestone with an open release task" >&2; exit 1; }
fi
for file in "${files[@]}"; do report "$file"; done

# Work in flight: the open pull requests by the task their title names.
if [ -n "$pulls_unread" ]; then
  printf 'Open pull requests: not read (%s)\n' "$pulls_unread"
else
  named="$(grep -wE "$id" <<<"$pulls" || true)"
  if [ -n "$named" ]; then
    printf 'Open pull requests that name a task:\n'
    sed 's/^/  /' <<<"$named"
  else
    printf 'Open pull requests that name a task: none\n'
  fi
  # One page is read. A full page may not be all of them.
  if [ "$(grep -c '' <<<"$pulls")" -ge 100 ]; then
    printf 'Open pull requests: 100 were read, and there may be more\n'
  fi
fi
