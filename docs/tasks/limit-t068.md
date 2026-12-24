# LIMIT-T068 fix: Bound what a directoryName that TSA-006 compares with a token's `tsa` field holds

Task detail for **LIMIT-T068** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIMIT-T061, whose bound holds such a name to 40
times where it holds what else fills a certificate's extensions to 15
([verification-budgets.md](../verification-budgets.md#what-a-verification-holds-and-takes)).

## What it holds

A token's `tsa` field that is a directoryName is compared with the TSA
certificate's subject and then with each directoryName of its subjectAltName
(TSA-006, `check_tsa_name`, `engine/src/verify/timestamp.rs`), and
`CanonicalName` (`engine/src/trust/names.rs`) decodes each whole to prepare it.
Since LIMIT-T061 a verification holds a name in a certificate's extension decoded
whole, with no limit for its length, in two places: this one, and where one
RDN is judged, as one RDN's attributes are held together
(16 times in an MSI of 127 MiB, the bound's other exception, not this task's). The other whole
decodes are of a path's certificate, of at most 65,534 octets (PATH-016).

| File, `reports` alone, integrity only, 2026-12-24 | Holds | Times the file |
| --- | --- | --- |
| a name of the whole file that does not match, in an MSI of 127 MiB; the file fails | 4,669 MB | 36.8 |
| the same in a PE of 127 MiB; and one before a name that matches, which verifies | 4,448 MB | 35.0 |
| a name that is the match but for its letters' case, half the file, in an MSI of 127 MiB; verifies | 2,632 MB | 20.7 |
| the same in a PE of 127 MiB | 2,394 MB | 18.9 |

The rows (l) of `held_memory_figures` (`engine/src/tests/held_memory/names.rs`)
make these files, the long name an RDN of two attributes out of order and then RDNs of one-letter CNs, the filling found to
hold the most. LIMIT-T061 does not move them: with the names in order, the judge of its figures measured 4,320 MB in the PE and
4,542 MB in the MSI on the product code of main at `7a5aca1`, and LIMIT-T061's head held 4,321 and 4,543. The files of 31 MB whose long name is the match verify
under today's counters, so main accepts that shape today. All are within the 40 times and 24 MiB. Today `cms_bytes` holds a token to
32 MiB, and so such a name to about 1.1 GB; LIMIT-T027 removes that counter.

## Two ways

- **Prepare a compared name one RDN at a time**, as LIMIT-T061 judges one, so
  that what is held is the prepared form, no longer than the name for these. It
  moves no verdict, if a name that does not decode anywhere still matches
  nothing but itself.
- **Refuse a name over 1 MiB among those TSA-006 compares**, the token's `tsa`
  field and the directoryNames of its TSA's subjectAltName, where refusing fails the
  token, so it only rejects more. OpenSSL reads no more of any name than that
  (`crypto/x509/x_name.c:24`, `:163-164` at 3a3f1356), a GeneralName's
  directoryName included (`crypto/x509/v3_genn.c:39`); Bouncy Castle has no cap.
  [PATH-041](../path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)
  has the same cap for a certificate's issuer and subject and says a `tsa` name
  and a name inside an extension have none, so it changes too.

**Not the cap on every GeneralName**, such as in what reads one for all its callers: that accepts
more. PATH-041 records it: "a CRL that revokes would stop revoking: run with the cap on every
name, two files that such a CRL revokes verified". It would be asked of the owner first.

rssig's reader of a scope's names, for a value x509-cert does not decode, has the
cap already (`general_name`, `engine/src/trust/written_names.rs`, CRL-T130),
which PATH-041 does not say yet: this task says it there, whichever way it takes.

TSA-T006 edits `check_tsa_name`'s walk of the subjectAltName: do the two
together, or the second on the first's.
