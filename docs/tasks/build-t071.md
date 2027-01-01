# BUILD-T071 build: Check what the first weekly, overlapping, waiting and failing fuzz runs show

Task detail for **BUILD-T071** in [TODO.md](../../TODO.md). Found in BUILD-T045. GitHub runs a schedule
only from `main`, so no pull request shows these, and `make status` shows no green run that did too little.

## Task form

```yaml
goal: "Each kind of scheduled fuzz run has been seen to do on GitHub what `fuzz.yml` means it to, or is fixed."
facts:
  - fact: "the first four six-hourly runs that finished fuzzed each target for 60 seconds, passed \"Add a corpus saved meanwhile\" and saved one cache each"
    source: "the logs of runs 51471000255, 51548482573, 51657038964 and 51691542585"
    reason: this kind needs no more
  - fact: "a weekly run of 60 seconds a target means that `github.event.schedule` is not the `cron` line `FUZZ_SECONDS` names"
    source: "`.github/workflows/fuzz.yml`"
    reason: such a run is green
  - fact: no two of those runs overlapped, and none had a failing target
    source: "`gh api repos/<owner>/<name>/actions/workflows/fuzz.yml/runs?event=schedule`"
    reason: the rest is not seen yet
change:
  - "what a run shows to be wrong, in `.github/workflows/fuzz.yml`"
done_when:
  - in the log of the first weekly run after 2026-12-23 a target's `DONE` comes 900 seconds after its `INITED`, or the most `fuzz.yml` allows if less
  - "of a six-hourly and a weekly run that overlap, both finish, and the later one's \"Add a corpus saved meanwhile\" restores the other's key"
  - a six-hourly run that arrives while another runs waits for it
  - "the first run since BUILD-T047 with a failing target is red, uploads `fuzz-artifacts-1` and `fuzz-artifacts-1-shrink`, and saves one cache"
  - a kind not seen by the time 0.4.0 is released is named, and the task may end without it
ask: []
waits_for: []
```
