# LIMIT-T047 test: Pin that the certificates a file's failures report are the file's own, each signature's from its own CMS

Record of **LIMIT-T047**, finished in PR #350.

## Task scope

```yaml
outcome: >-
  Tests hold that the failures of a file report only the certificates of
  their own signatures, one certificate at most twice a failure, and in
  all at most four times the octets the file's signatures hold, however many
  signatures there are, and POLICY-003 states it; before, only the
  `report_certificates` counter stood for it.
changelog: none
changes:
  - "`engine/src/tests/failure_certificates.rs` (new): the tests, their
    inputs built in memory"
  - "`engine/src/tests.rs`: the line that names the new module"
  - "`docs/policy.md`, POLICY-003: a Unit tests field and a Note with the
    bound"
  - "`docs/verification-budgets.md`: one sentence that points to POLICY-003"
  - "`TODO.md`: this task's entry goes, LIMIT-T050 is added, LIMIT-T027
    waits for it, and the LIMIT row of \"Next task numbers\" is raised"
  - "`docs/tasks/limit-t047.md` (new): this record"
  - "`docs/tasks/limit-t027.md`, \"Order of work\": a row for LIMIT-T050"
  - "`milestones/0.4.0.txt`: the line `required LIMIT-T050`"
must_not_change:
  - "any production code, so any verdict and any JSON a result or an error
    carries"
  - "POLICY-003's rule: only its Unit tests field and its Note are added"
entries_read: [POLICY-002, POLICY-003, CRL-011, CRL-054, CRL-065, LIMIT-003, LIMIT-007, TIME-009, TIME-013]
entries_changed: [POLICY-003]
cases: []
done_when:
  - "each test of `engine/src/tests/failure_certificates.rs` passes, and one
    of them fails under each of: an outcome copying the primary failure's
    certificate; a nested signature given the outer CMS's certificates; a
    list naming a certificate once for each path; the deciding root
    reported whole; the file's error carrying the last failure's
    certificate; the no-CRL list written twice; a certificate whose CRL has
    expired listed also as one without a CRL; a stuck path asked about; the
    list of certificates with a replaceable CRL left out; a revocation
    listing another path's certificate without a CRL also as one whose CRL
    has expired; a root whose KeyUsage does not decode reported whole; the
    certificate not valid at the signing time reported again, or the one
    expired within the second of a fractional time (TIME-013); a
    countersignature's failure adding the signature's other
    certificates; the error after CRL retrieval, a bundle member's,
    or an RDP signer's timestamp's, holding itself again under a
    detail. No case can show the bound: it is a size, and no verdict or code moves with it"
  - "RDP's `choose_usage_failure` naming a certificate in all three lists
    fails `a_revoked_usage_is_reported_and_names_another_usages_gaps` in
    `engine/src/rdp.rs`, which held it before this task"
  - "`cargo test --locked -p rssig-engine --features retrieval --lib
    failure_certificates` passes: without the feature the test of CRL
    retrieval is not compiled; the whole workspace's tests have it"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [LIMIT-T027, LIMIT-T043, LIMIT-T048, LIMIT-T049, LIMIT-T050]
review: "opus: test code changes under `engine/src`"
milestone: "0.4.0"
checked_against: 202a4ba 2026-12-23
open_points:
  - "An MSIX/AppX signature part may be compressed in the file, so the
    bound is of the signature as rssig expands it (at most 4 MiB), not of
    the file's octets: LIMIT-T050 measures a bundle and bounds it or says
    why it is safe."
```

## What was measured

`cargo test --locked -p rssig-engine --features retrieval --lib failure_certificates -- --nocapture`
prints, for each input, the file's octets and the JSON its failures or its
result take. But for a compressed MSIX signature each is linear in the file
and none grows with the number of signatures: the most is 10.63 bytes of JSON
for each octet of a file, of one signature that holds two certificates of its
signer's CA and whose signer's CRL has expired (4,584 octets, 48,729 bytes),
and 6.36 for 64 signatures whose CA's CRL is not yet valid.
