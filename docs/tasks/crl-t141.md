# CRL-T141 fix: Take CRL retrieval's limits from OpenSSL and Bouncy Castle (owner decision)

Task detail for **CRL-T141**.

## Task form

```yaml
goal: Each limit of CRL retrieval is a reference's figure or a stated departure, by the owner's answer.
facts:
  - fact: "the engine keeps 64 CRLs and 32 MiB of roots and CRLs, takes a body of 8 MiB, 64 entries a response and points of 2,048 octets"
    source: LIMIT-002, CRL-093, CRL-045 and CRL-046
    reason: neither reference caps a store or a response
  - fact: "`HttpCrlSource` makes 64 requests of 64 URLs, 16 points a certificate and 16 HTTP requests"
    source: "`src/crl.rs`"
    reason: rssig's own
  - fact: "it reads 32 MiB and 16 MiB again, and stops after 30 s, 5 s a read, a header of 16 KiB and four abandoned lookups"
    source: "`src/crl.rs`"
    reason: a source needs limits of its own
  - fact: "OpenSSL fetches 32 MiB a CRL; Bouncy Castle waits 15 s to connect and to read, Windows 15 s a URL"
    source: "`docs/verification-budgets.md`, What the references bound"
    reason: the figures there are to take
  - fact: a path search checks at most 1,024 CRL signatures whatever the store holds
    source: LIMIT-012
    reason: the count of 64 no longer bounds that work
change:
  - LIMIT-002, CRL-092, CRL-093, CRL-045 and CRL-046, `engine/src/retrieval.rs` and `src/crl.rs`
done_when:
  - the owner's answers are in those entries
  - "a test shows whether, under `any`, a rule that rejects a signature before its path search spares an allowance, so that another passes where it failed"
ask:
  - "Whether the 64 retained CRLs go. Recommended: yes; the 32 MiB alone then bound what a source adds, about 200,000 of the smallest CRLs."
  - "Whether the 32 MiB a store retains and the source's own request and time limits stay. Recommended: yes, as rssig's own: a fetched body is a source's, not the caller's configuration."
  - "Whether a body may have OpenSSL's 32 MiB. Recommended: only if the octets retained, those a source reads and the command line's 8 MiB a file rise with it; else 8 MiB stays."
waits_for: []
```
