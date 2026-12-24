# DOC-T057 docs: Write the changelog as one line a pull request under Features, Fixes and Others, and refuse any other form

Task detail for **DOC-T057** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## The owner's words

2026-12-24, about 10:25 UTC, typed in the Claude conversation:

> for the changelog. only allow conventional changelog style, with #pr nimber at the end
>
> feature:
>
> fix:
>
> others:
> ( non fix and feat come here)
>
> can check release please

Read as: the style the tool release-please writes. About 10:38 UTC, a
selection prompt, checked by a second agent before it was shown:

- "Who writes the lines?" The owner chose **"Each pull request writes a
  line"**: "By hand, under the right heading. The pre-push check allows one
  line of about 120 characters at most that ends with the pull request's
  number. Pro: the line can be worded for a user. Con: every pull request
  still edits the file, and the wording still draws review findings." Not
  chosen: "A script, from titles (Recommended)", "The release-please action".
- "What happens to the old text?" The owner chose **"Convert every
  release"**: "Also replace 0.3.0, 0.2.0 and the baseline with lists from the
  titles. Pro: one style in the whole file; the script can do most of it.
  Con: about 840 more lines of old text to check for facts before they go; a
  few old titles have no number." Not chosen: "Replace Unreleased only
  (Recommended)", "Keep the old, new from now".

## What is fixed, and what the task decides

Fixed by the owner: three groups (features, fixes, and others for every type
that is neither); one line a pull request, of about 120 characters at most,
written by hand; the pull request's number at the end of the line; no other
form is allowed; every release in the file is converted.

For the task to decide and say: the headings' exact text; the limit's exact
number and what a line may hold beside the text (the scope, the task ID); how
`make pr-check` and a repository test refuse another form; the line of a
commit that has no pull request (below); whether `CHANGELOG.md`
still merges by union ([testing](../testing.md#the-changelogs-union-merge))
once lines sit under three headings.

## Ask first

- AGENTS.md, "Task tracking", says a commit adds a line "If the change is one
  users can see". With an "Others" group every pull request adds one. The
  owner sees the exact new wording before it merges (the `owner-question`
  skill).
- A skill's sentence that changes when a line is due: it changes what a
  commit must hold, so it is no skill upkeep ([glossary](../glossary.md)).
- Anything else that the two answers above do not settle and that changes
  what merges.

## The order

1. The old text holds facts (what was accepted before and after, migration
   notes). Before an entry is replaced, each fact only it holds moves to where
   its rule lives: a decision entry, or the migration notes of
   [library](../library.md), or the document a user reads for it where neither
   fits. The pull request lists what moved and what was dropped on purpose.
2. "Unreleased": one line for each pull request merged since the 0.3.0 release
   commit `f2cab79`, from its title, under its group. DOC-T056's entry goes
   where its change is.
3. 0.3.0, 0.2.0 and the baseline: the same, from the titles of their commits.
   The task finds and names the commit where each begins and ends (0.3.0 ends
   at `f2cab79`). Of the eight titles up to `f2cab79` that end with no number,
   one has a pull request by GitHub's lookup (`b4c6b86a`, #239) and seven have
   none (`aa738e50`, `449feab9`, `d2cc0451`, `e305d983`, `68a78dec`,
   `c9f08c2b`, `d8d7d6ec`): the task decides their form and says so.
4. The check, with a broken copy of each rule it holds seen to fail.
5. [release](../release.md), the changelog's own header, the glossary and the
   skills that name the changelog say the new form once.
6. The open pull requests each hold a long entry: tell the coordinating
   session when this merges, so their sessions are told.

At `d72f2ca`: "Unreleased" holds 54 entries in 564 lines; the released parts
about 840 lines; main has 148 commits since `f2cab79` (1 feat, 57 fix, 90 of
other types; 19 `docs:` titles have no scope).
