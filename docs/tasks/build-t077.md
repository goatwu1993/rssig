# BUILD-T077 build: Fuzz and shrink four targets at a time in the fuzz job

Task detail for **BUILD-T077**.

The owner asked for a faster fuzz job on 2026-12-31. Four at a time is the coordinating session's choice over one job a
target, which would build 27 times and need a job to join the corpus.

## Task form

```yaml
goal: The fuzz job runs and shrinks four targets at a time on its one machine, each for its full time.
facts:
  - fact: the targets run one after another in one job
    source: "`fuzz` and `fuzz-cmin` in the `Makefile`"
    reason: this is what changes
  - fact: with 27 targets of 300 seconds, run 52997869833 fuzzed for 138 minutes and shrank for 13; the build took two
    source: the run's step times, 2026-12-31
    reason: the figure to beat
  - fact: each target has its own folder of the corpus
    source: "`fuzz/seed-corpus.sh`"
    reason: one cache still holds all of it
  - fact: a target may use 2,048 MB and an input ten seconds
    source: "`FUZZ_FLAGS` in the `Makefile`"
    reason: four at a time must stay inside the machine's memory, and a busy machine must not make a timeout
  - fact: the duration check divides 270 minutes by the number of targets
    source: "`fuzz.yml`, Check the requested duration"
    reason: its figure and the weekly duration follow the new sum
change:
  - "`fuzz` and `fuzz-cmin` in the `Makefile`, with the number at a time as a variable"
  - "`fuzz.yml`, its duration check and times, `tests/repository/fuzz_workflow.rs` and docs/fuzzing.md"
done_when:
  - every target still runs after one fails, and the run fails and names each that failed, by a test
  - each target's output can be read apart from the others
  - the runs each target makes in a second, one at a time and four at a time, are compared on one machine and written in the pull request
  - a 300-second run of all targets ends within 70 minutes on GitHub's machine
ask: []
waits_for: []
```
