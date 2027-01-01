# BUILD-T081 build: Try each mutant on the quick tests first in `make mutants`

Task detail for **BUILD-T081**.

On 2027-01-01 pull requests #570, #573 and #576 were green and waited for this run alone or for one more review; #570 for over two hours.

## Task form

```yaml
goal: "`make mutants` tries every mutant on the quick tests, then each one left on every test, and says the same as today."
facts:
  - fact: a mutant meets the unit tests and test targets of both packages, but `manifest` and `repository`, until a test program fails
    source: "`NOT_RUN` in `tests/repository/mutants.rs`"
    reason: each mutant left still meets all of these
  - fact: in CRL-T076 two hours tried 141 of 389 mutants, three at a time on four cores; its tests took about 110 seconds
    source: session of PR 570, 2027-01-01
    reason: the figure to beat
  - fact: with the tests over two seconds left out, the tests of an unchanged copy took 6 seconds, not 64
    source: the same session
    reason: most of the time is a few slow tests
  - fact: run alone, the tests of the seven changed modules took 55 seconds, and one of them 45
    source: "`what_is_kept_of_a_certificates_points_answers_as_a_fresh_reading_does` in `engine/src/trust/listed_points/tests.rs`"
    reason: a slow test may also be made quicker, if it still checks as much
  - fact: "`--iterate` of cargo-mutants leaves out what an earlier run caught"
    source: the same session, cargo-mutants 27.1.0
    reason: it may join the two steps; its handling of a changed tree is not checked
change:
  - "`tests/repository/mutants.rs`, `make mutants` and docs/testing.md"
done_when:
  - a mutant is listed as missed only after every test passed on it, and as timed out only by the step that runs every test, with that step's limit; a test holds both
  - which tests are slow is measured by the run, or a test fails when a listed name no longer exists
  - one file with caught and missed mutants gives the same lists before and after, with both times in the pull request
  - the run still fails when any test, a slow one included, fails with nothing changed, before it counts as catching a mutant, by a test
  - a stopped run can go on without trying again what was caught; a change of a file, of the three variables or of the tool starts afresh, by a test
ask: []
waits_for: []
```
