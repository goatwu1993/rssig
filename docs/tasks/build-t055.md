# BUILD-T055 build: Upload the crashing inputs of a fuzz run that is cancelled or times out

Task detail for **BUILD-T055** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found while [BUILD-T047](build-t047.md)'s question was
prepared.

- **Today.** The step "Upload crashing inputs" of
  [fuzz.yml](../../.github/workflows/fuzz.yml) runs `if: failure()`. A run that
  is cancelled, by hand or at the job's timeout, is no failure, so what its
  targets had found by then is not uploaded.
- **Reported, not verified.** Runs 48481491826, 48496722836 and 48500198529, under
  the earlier cancelling of a run by a newer one, each had a timeout finding and
  no artifact.
- **Not verified either.** Whether a step can still upload once the job has
  reached its timeout.
- **A CI change**, so the owner's to decide
  ([release.md](../release.md#proposed-ci-jobs)). BUILD-T047's session may take it
  in the same change if the owner agrees then.
