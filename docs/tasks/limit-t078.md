# LIMIT-T078 fix: Keep what a CRL says of a certificate in 4 octets

Task detail for **LIMIT-T078** in [TODO.md](../../TODO.md). Found by the scope of LIMIT-T077.

## Task form

```yaml
goal: What a certificate keeps of the CRLs it is judged by is at most 4 KB, whatever the store holds, and no CRL is matched with it again.
facts:
  - fact: "each certificate judged on a path keeps an entry for each CRL it met, and another where its issuer's has an issuingDistributionPoint"
    source: "`issuer_names` and `coverage` in `engine/src/trust/listed_points.rs`"
    reason: "two maps, each entry with a `Weak`: about 60 octets each"
  - fact: "64 RDP signers of 50 paths each, 1.4 MB, beside 1,065 CRLs: 198 MB held of 88 MB allowed"
    source: "a scratch test at ae6ad57; none in the tree"
    reason: "the file verifies; 30 MB with neither kept"
  - fact: "with 900 CRLs that have an issuingDistributionPoint: 369 MB of 93 MB allowed"
    source: the same
    reason: "31 MB with neither kept"
  - fact: "smaller files pass it too: 64 signers beside 400 CRLs, or 250 with an issuingDistributionPoint; 10 signers beside 900 of those"
    source: "the judge of PR #491, scratch"
    reason: "91, 107 and 69 MB of 88, 92 and 44"
  - fact: "an answer is asked only of the first 1,024 CRLs of a certificate's issuer, over all searches of a verification"
    source: "`evaluate_crls`, `crl_signature` and LIMIT-012"
    reason: "each is charged first, in the store's order"
  - fact: "dropping the answers with each search matches shared certificates again in each of 192"
    source: "arithmetic: 50 CAs and 64 CRLs of 16,000 names, 64 signers: 200 to 600 s, main 3 to 10"
    reason: "LIMIT-T018 kept them for every search"
  - fact: "`certificates` and `crypto_operations` refuse both files today; the command line's 64 CRLs hold 48 MB of 85"
    source: "the scratch test; `engine/src/verify/budget.rs`"
    reason: LIMIT-T027 removes those counters, so it waits for this task
change:
  - "the issuers of a certificate and a CRL are compared by digests each holds once; nothing is kept of the comparison"
  - "the verification's cache numbers each CRL it loads; a certificate keeps a sorted list of 4 octets a CRL, its number and its answer in each role, for one cache at a time"
done_when:
  - "both files, one of 16,000 small certificates and one of short certificates before long ones are rows of a figure test that asserts the memory bound; the first two fail on today's code"
  - "a certificate keeps at most 1,024 answers over several searches, and nothing of a CRL without an issuingDistributionPoint"
  - "no answer is read for a CRL of another cache, or without a number"
  - "the rows and `certificate_point_figures` stay within times stated before they are measured"
  - "docs/verification-budgets.md no longer lists the exception under \"Not in it\""
  - the verdict report moves nothing
ask: []
waits_for: []
```
