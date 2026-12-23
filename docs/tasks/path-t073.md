# PATH-T073 fix: Check a subject's emailAddress and a SmtpUTF8Mailbox against an rfc822Name constraint

Task detail for **PATH-T073** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found by the research for PATH-T036 and opened with the
owner's answers of 2026-12-23. It only rejects more and changes an Observed
entry (PATH-022), so it is the agent's call (AGENTS.md, "Pre-1.0 flow",
item 2).

## Today: rssig accepts what it should reject

`check_certificates` (`engine/src/trust/rssig_path/names.rs`) checks each
subjectAltName name and then the subject as a directoryName. It never reads an
emailAddress in the subject, so these pass an rfc822Name constraint they
break:

- a signer with `emailAddress=eve@evil.example` in its subject and no
  subjectAltName, under a CA permitted `example.com` only or excluding
  `evil.example`;
- a signer whose subjectAltName holds a SmtpUTF8Mailbox (an otherName) in an
  excluded domain: `conforms` compares names of the same tag only.

An rfc822Name in the subjectAltName does fail, inside the subtree or not. The
research ran inputs of both kinds through the builder. webpki has the same gap,
so the path differential says nothing.

The review of PR #375 confirmed the emailAddress half on the command line, and
the session that opened this task ran it again, without revocation. The input
is `good-appx-publisher-keywords.msix`, whose signer has
`emailAddress=publisher@example.invalid` and no subjectAltName, and its root is
`root.der` patched with one rfc822Name constraint (its signature not renewed).

| Constraint of the root | rssig | OpenSSL 3.0.13, the same leaf |
| --- | --- | --- |
| none (control) | exit 0 | accepts |
| excludes `example.invalid` | **exit 0** | error 48, excluded subtree violation |
| permits `other.example` only | **exit 0** | error 47, permitted subtree violation |

Not run: the SmtpUTF8Mailbox half on the command line (its gap is read in the
code), an intermediate's constraint, OpenSSL at the pinned commit, and Bouncy
Castle.

## What the sources say

- RFC 5280 section 4.2.1.10: when a constraint is on the rfc822Name form and
  the certificate has no subjectAltName, "the rfc822Name constraint MUST be
  applied to the attribute of type emailAddress in the subject distinguished
  name".
- OpenSSL 3a3f1356 checks every emailAddress of the subject as an email name
  (`crypto/x509/v3_ncons.c:311-330`) and treats a SmtpUTF8Mailbox as one
  (`:509-516`, citing RFC 8398 section 6).
- Bouncy Castle e03fee0b checks the subject's emailAddress
  (`RFC3280CertPathUtilities.java:1025-1031`). The research read that it
  compares a SmtpUTF8Mailbox as an otherName; check that.

## The work

Until PATH-T074 processes the form, fail such a name under any rfc822Name
constraint, as an rfc822Name in the subjectAltName fails today. Decide whether
the subject's emailAddress is checked beside a subjectAltName too, as OpenSSL
does, or only without one, as the RFC's sentence says. Correct PATH-022, add a
predicted difference, and add good and bad cases first. PATH-T036 and PATH-T074
wait for it, as both accept signers under constraints that fail them today.
