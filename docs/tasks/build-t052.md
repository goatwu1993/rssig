# BUILD-T052 build: Measure a build cache and a split Lint job now that dependencies are optimised

Task detail for **BUILD-T052** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

Two ideas, neither measured:

- **A build cache**: the registry and the dependencies' build output kept
  between runs. The owner was told on 2026-12-23 that it "would save under a
  minute, so it is not offered" ([the question](build-t051.md#owner-decision)).
  Since BUILD-T051 each job that compiles the dependencies optimised pays for
  that in every run.
- **A split of the Lint job**, whose `make lint` runs its passes one after
  another. Lint is the longest job in all but one of the tabled runs of
  BUILD-T051's change as it is ([table](build-t051.md#on-ci)).

Measure both from the timestamps in the job logs of finished runs (cargo's
`Finished` lines for compile time, and the passes of `make lint`), then decide
with the figures. The owner is asked only for what
[AGENTS.md](../../AGENTS.md#pre-10-flow), item 1, lists, such as a
job that would run less often or a new third-party action for the cache.
