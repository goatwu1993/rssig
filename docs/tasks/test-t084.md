# TEST-T084 test: Run OpenSSL and Bouncy Castle on what the cases hold, and list each difference

Task detail for **TEST-T084**.

The owner asked on 2026-12-31 whether rssig still rejects or accepts what they do not, and put the audit in 0.5.0.
Neither reads the Windows formats, so what is compared is the signature, the timestamp, the path and the revocation.
The tools that read the formats are TEST-T012's. TEST-T064 also runs OpenSSL: the first of the two to be done settles
where the binary comes from, and the other uses it.

## Task form

```yaml
goal: One command runs OpenSSL and Bouncy Castle on what the cases hold and lists each verdict that differs from rssig's, with the entry or task that explains it.
facts:
  - fact: 53 cases of x509-limbo and none of PKITS are accepted against the corpus, and each has a reason
    source: "`docs/limbo.md` and `docs/pkits.md`"
    reason: the two corpora test paths and CRLs alone, not CMS or timestamps
  - fact: the entries cite the code of both references, and few cite a run
    source: "`docs/decisions.md`, Sources"
    reason: a reading can be wrong
  - fact: a tool's success exit is not a trusted verdict
    source: "TEST-T012's entry"
    reason: what each reference checked is part of what is compared
  - fact: a reference is read and cited, never built, linked or run by rssig
    source: "`docs/decisions.md`, Reference sources and Disputed results"
    reason: this is a step apart; say where each binary comes from, at the pinned commit, or change the sentence
  - fact: neither package may depend on OpenSSL, and an ordinary test may not need it
    source: AGENTS.md
    reason: the command stands apart, as `limbo/` and `pkits/` do
change:
  - "a harness of its own, run by hand, that takes each case's signature, certificates, roots, CRLs and time"
  - "a committed list of the differences, which fails the run when it is not the run's"
  - "docs/testing.md, how to run it, with the commit, the roots, the time and the revocation settings each reference is given"
done_when:
  - every case is compared or listed with the reason it cannot be
  - each difference names a decision entry that allows it, or an open task in `milestones/0.5.0.txt`
  - each known difference that no case holds has a case first, or the reason it cannot
  - the differences are listed by direction, with those where rssig accepts and both refuse first
  - a changed verdict in the list makes the run fail, seen once
ask: []
waits_for: []
```
