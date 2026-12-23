# BUILD-T046 test: Confirm that RDP-T007 cured the RDP input `verify_trusted` timed out on in CI's fuzz runs

Task detail for **BUILD-T046** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- **The finding.** From 2026-12-16 to 2026-12-22 six fuzz runs on main failed in
  `verify_trusted`, each on the same input, which took 10 to 15 seconds against
  a limit of 10. It is an RDP file of the corpus the target starts with, not a
  mutation. The weekly run of 2026-12-21 (run 50781054826, job 156707254486, at
  commit `0153a57`) is one; the last is run 50981980041, at `fe13b8f`.
- **What it cost.** A failed run saves no corpus, so all six restored the save of
  run 49725771011, of 2026-12-16, and lost what they had found. An input like it
  would stop every scheduled run from saving in the same way (BUILD-T047).
- **The likely cure.** Run 50999323265, at `21344b4`, restored that same save,
  passed and saved. Between the two commits are APPX-T013 and RDP-T007, which
  builds an RDP signature's certificate reports once and not once a signer.
- **The input** is `timeout-79cf98f31b51dc458f91414946b38557dd69c9cf` in the
  artifact `fuzz-artifacts` of each failed run. The weekly run's expires
  2027-01-04T15:03Z.
- **Without the artifact**, the job's log
  (`gh api repos/<owner>/<name>/actions/jobs/156707254486/logs`) prints the
  input's octets as decimal numbers in one bracketed list under the line that
  ends in "Output of `std::fmt::Debug`:". Written out as octets they are the
  input, which has been checked: 29,458 bytes, whose SHA-1 is the one in the
  file's name.
- **The work.** Time the target on the input at `fe13b8f` and at `21344b4`. If
  RDP-T007 is the cure, check that a fixture of it holds such an input's cost
  down, and add one if none does; if it is not, follow
  [Handling a finding](../fuzzing.md#handling-a-finding).
