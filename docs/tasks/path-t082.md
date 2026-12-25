# PATH-T082 fix: Process URI name constraints

Task detail for **PATH-T082**. The owner's answer is whole in
[path-t036.md](path-t036.md#owner-decision): "Names, emails, URIs
(Recommended)", 2026-12-23. It accepts more, as answered, and changes PATH-022.

## Task form

```yaml
goal: A URI in a subjectAltName is compared with a URI name constraint by its host.
facts:
  - fact: any URI constraint fails any URI, inside the subtree or not
    source: directory_names_uris_and_other_forms_are_not_processed
    reason: the behaviour that changes
  - fact: >-
      the constraint is a host, or a domain with a leading period, and a URI
      with no authority, or with an IP address as host, must be rejected
    source: RFC 5280 section 4.2.1.10
    reason: the rule
  - fact: OpenSSL takes the host with OSSL_parse_url, Bouncy Castle by hand and without a scheme
    source: OpenSSL 3a3f1356 crypto/x509/v3_ncons.c:779 (nc_uri); Bouncy Castle e03fee0b PKIXNameConstraintValidator.java
    reason: a URI on which they take different hosts fails, as such an email name does (PATH-022)
  - fact: Bouncy Castle strips a trailing period and takes a host without "//"; OpenSSL does neither
    source: isURIConstrained and extractHostFromURL; nc_uri
    reason: two more spellings on which they differ
  - fact: the URI rows of PKITS 4.13 agree today only because rssig lacks the form
    source: docs/pkits.md, "What the agreement is worth"
    reason: their expected result is derived again
change:
  - names.rs, a host read from the URI and compared as email_matches compares one
  - a predicted difference of the path differential, and rssig_path::webpki_refuses_names
  - uri-name-constraints in CAPABILITIES (pkits/src/main.rs), and docs/pkits.md
  - PATH-022, and each document that says a URI constraint is not processed
done_when:
  - cases of a URI inside and outside a permitted and an excluded subtree
  - make pkits accepts 4.13.34 and 4.13.36, and rejects 4.13.35 and 4.13.37
  - make limbo has no new fail-open row
ask: []
waits_for: []
```
