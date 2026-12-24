# BUILD-T056 build: Show when a fuzz corpus could not be shrunk

Task detail for **BUILD-T056** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found while [BUILD-T047](build-t047.md) was built.

- **Today.** When the merge fails, `cargo fuzz cmin` (read in the source
  of cargo-fuzz 0.13.2) prints "Failed to minimize corpus", leaves the
  corpus as it was and exits 0. So `make fuzz-cmin` passes, and
  [fuzz.yml](../../.github/workflows/fuzz.yml) saves that corpus unshrunk, after a
  run that passed and after one that failed.
- **What it costs.** No input is lost. If the merge of one target failed every
  time, its corpus would grow run after run and nothing would say so.
- **Seen?** Not in run 51471000255 of 2026-12-24, the one log searched for the
  message.
- **To decide.** Whether `make fuzz-cmin` fails on that message, after it has gone
  through every target, or only reports it. If it fails, `fuzz.yml` saves nothing
  of that run, which goes against what BUILD-T047 is for.
