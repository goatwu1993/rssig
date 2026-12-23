# Commands for a pull request

The `gh api` and `git` form of each step the `take-task` and
`pr-maintenance` skills name. Where an environment refuses one (some refuse
`gh pr`), its own instructions say what to use. `<n>` is the pull request's
number, `<branch>` its branch.

```sh
# The repository, as owner/name, from the remote. Files these steps write go
# outside the checkout, and the title is the commit's subject.
slug="$(git remote get-url origin | sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"
work="$(mktemp -d)"
title="$(git log -1 --format=%s)"

# List the open pull requests, drafts included; a task is held when a title
# names its ID. `make status` prints those that name a task.
gh api "repos/$slug/pulls?state=open&per_page=100" \
  --jq '.[] | "#\(.number)\(if .draft then " (draft)" else "" end)  \(.title)"'

# The files of a pull request.
gh api "repos/$slug/pulls/<n>/files?per_page=100" --jq '.[].filename'

# The head is on the latest main: exit 0. For a high-risk pull request,
# before each push and the merge.
git fetch origin main && git merge-base --is-ancestor origin/main HEAD

# Whether GitHub reports a conflict with the base: `true` is none, `false`
# one, `null` not computed yet (ask again). A low-risk pull request merges
# without a rebase on `true`.
gh api "repos/$slug/pulls/<n>" --jq '.mergeable'

# Push a new branch, then every later push of the one amended commit.
git push -u origin <branch>
git push --force-with-lease origin <branch>

# Open a draft. The description is written to "$work/description.md".
gh api "repos/$slug/pulls" -f title="$title" -f head=<branch> -f base=main \
  -F draft=true -F body=@"$work/description.md" --jq '.number'

# Edit the title and the description.
gh api -X PATCH "repos/$slug/pulls/<n>" -f title="$title" \
  -F body=@"$work/description.md" --jq '.html_url'

# Mark a draft ready for review: the first in a cloud session, where
# `gh pr` is refused, the second elsewhere.
gh api -X POST "repos/$slug/pulls/<n>/ccr/ready_for_review"
gh pr ready <n>

# Close a draft that lost its claim (the take-task skill, section 2).
gh api -X PATCH "repos/$slug/pulls/<n>" -f state=closed --jq '.state'

# The check runs of the head: status, conclusion, name.
gh api "repos/$slug/commits/$(git rev-parse HEAD)/check-runs?per_page=100" \
  --jq '.check_runs[] | "\(.status) \(.conclusion // "-") \(.name)"'

# Wait for CI before a round is judged and before the merge: until the newest
# run of each check of the head, or of the commit given, has completed, the
# fuzz job left out until it completes. A run that
# a newer one of the same name replaced (cancelled, it stays listed) is not
# read. Status 0 when each is `success`, 1 when one is not (a fuzz job that
# failed included), 2 when none had started after ten minutes or an hour
# passed.
wait_for_ci() {
  local minute found commit
  commit="${1:-$(git rev-parse HEAD)}"
  for minute in $(seq 1 60); do
    found="$(gh api "repos/$slug/commits/$commit/check-runs?per_page=100" \
      --jq '.check_runs | group_by(.name) | map(max_by(.id))[]
        | select(.name != "Fuzz all targets" or .status == "completed")
        | "\(.status) \(.conclusion // "-")"')"
    if [ -n "$found" ] && ! grep -qv '^completed ' <<<"$found"; then
      ! grep -qv '^completed success$' <<<"$found"
      return
    fi
    if [ -z "$found" ] && [ "$minute" -gt 10 ]; then return 2; fi
    sleep 60
  done
  return 2
}
wait_for_ci

# CI's verdict report for the head: the log of the job "Verdict report" from
# the report's first line to the line that ends it, without the time each
# log line starts with. Nothing, and status 1, until that job has finished
# and when it failed before the line that ends the report.
job="$(gh api "repos/$slug/commits/$(git rev-parse HEAD)/check-runs?per_page=100" \
  --jq '[.check_runs[] | select(.name == "Verdict report")] | max_by(.id) | .id // empty')"
gh api "repos/$slug/actions/jobs/$job/logs" | sed -E 's/^[0-9-]+T[0-9:.]+Z //' |
  awk '/^base: merge-base of / { on = 1 }
    /^verdict report: end$/ { printf "%s", text; ended = 1; exit }
    on { text = text $0 "\n" }
    END { exit !ended }'

# Merge by squash with the head pinned: `sha` is the head you checked,
# and the merge is refused if the branch has moved. The subject is the title
# with the number; the body is the commit's own.
git log -1 --format=%b > "$work/message.txt"
gh api -X PUT "repos/$slug/pulls/<n>/merge" -f merge_method=squash \
  -f sha="$(git rev-parse HEAD)" -f commit_title="$title (#<n>)" \
  -F commit_message=@"$work/message.txt" --jq '.sha'

# After a merge without a rebase: main's checks of the merge commit, `<sha>`
# being what the merge printed. The pull request's "Verdict report" job does
# not run on main. Status 1 is read from the list of check runs above, with
# `<sha>` for the head.
wait_for_ci <sha>

# Take over a pull request's branch (the take-task skill, section 7).
branch="$(gh api "repos/$slug/pulls/<n>" --jq '.head.ref')"
git fetch origin "$branch" && git checkout -B "$branch" FETCH_HEAD
```

The newest run of each check of the head must be green, and one that has
not started is not. "Fuzz all targets" is the fuzz job, the one that may still be running
at a merge (AGENTS.md, "Pre-1.0 flow"); "x509-limbo" runs only for the paths
`.github/workflows/limbo.yml` lists.

A description links the scope's block on the branch, which an amend does
not break:
`https://github.com/<owner>/<name>/blob/<branch>/docs/tasks/<id>.md#task-scope`.
