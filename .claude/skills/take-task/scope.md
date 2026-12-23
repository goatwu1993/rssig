# The task scope

Copy the block into `docs/tasks/<id>.md`, directly under a "## Task scope"
heading placed after the document's header, and fill every field.
`tests/repository/harness.rs` checks the form. The claim comes first (the
take-task skill, section 2): the same heading over a block of one line,
`claimed: 2026-01-01` with today's date, which the fields below join and
which goes when the scope has been checked.

````markdown
## Task scope

```yaml
outcome: >-
  One sentence: what is true after the task that is not true before.
changelog: none          # or the line for "Unreleased", if users can see it
changes:                 # every site: a file and what in it, or an entry ID
  - "`path/to/file.rs`, `function_name`: what changes"
  - "`path/to/new_test.rs` (new): what it holds"
already_done: []         # optional: what the entry asks for that main has
must_not_change:         # what a reviewer tries to break first
  - "any verdict or any JSON a result carries"
entries_read: []         # decision entries the work relies on, as IDs
entries_changed: []      # decision entries it adds or edits
cases: []                # cases and fixtures added, changed, renamed or moved
done_when:               # each a check someone else can run
  - "the named test fails without the change and passes with it"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none          # or one of the two forms below
# tasks that must merge first: one line, with nothing after the list
depends_on: []
touches: []              # tasks that change the same function, row or entry
review: "sonnet: why"    # or "opus: why" (review-loop, "Who reviews")
risk: "high: why"        # or "low: why" (docs/glossary.md, "risk class")
milestone: none          # or a version that has a file under milestones/
checked_against: 0000000 2026-01-01   # main's commit and the date
open_points: []          # optional: what could not be established
```
````

- The commit body and the description are built from these fields
  (pr-maintenance, "Title and description").
- `ask_first` is `none`, or a question for the owner in one of two states,
  a quoted or folded string because it holds a colon:
  `"not answered: <the question>"`, then
  `"answered 2026-01-01: <the question and the owner's words>"`. A pull
  request does not merge on the first, and a record never holds it.
- A file the task adds is written `` `path` (new) ``; every other
  `dir/file.ext` in single backticks under `changes`, `must_not_change` or
  `done_when` is in the tree while the task is open. Name a function, a test or an entry, not a
  line number.
- `depends_on` and `touches` name tasks by ID; one that has finished since
  may stay. `depends_on` stays on one line, which `make status` reads and
  the test requires. `touches` is for the reviewer and for the rebase, and
  makes nobody wait.
- `review` is decided by what the change does, not by what the task
  intends, and so is `risk` (docs/glossary.md, "risk class"), whose line
  starts `risk: "low: ` or `risk: "high: ` because `scripts/pr-check.sh`
  reads it; a scope without the field is high.
- A task whose result is a figure states the bound in `done_when` before
  the figure is measured
  ([Measured figures](../../../docs/testing.md#measured-figures)).
