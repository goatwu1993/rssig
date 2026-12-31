# PATH-T065 fix: Decide whether one public key encoded two ways is one key for CRL-053, PATH-007 and PATH-013 (owner decision)

Task detail for **PATH-T065** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

CRL-053 (`anchor_key`, the roots whose KeyUsage must permit cRLSign) and
PATH-007's rule for a signer without an extKeyUsage (`roots_with_eku`, every
configured root of the anchor's key) both take two roots as one key only when
their SubjectPublicKeyInfo bytes are equal, as rssig's builder groups
anchors (`anchor_roots` in `engine/src/trust/rssig_path/mod.rs`; the
test-only webpki seam does the same in `same_anchor`). The same public key written another way, such as a
compressed EC point beside an uncompressed one, or RSA parameters NULL beside
absent, is then another key: a root carrying an extKeyUsage in one encoding
does not close the path through a root of the other, and a CRL-053
restriction does not carry over. Decide whether keys compare by their decoded
value; matching more roots rejects more under PATH-007 and may move CRL-053's
verdicts either way, so check it against OpenSSL and Bouncy Castle first.
Found in PR #290's review (round 8). PATH-039 (PR #298) compares keys the
same way where it takes a certificate at the top of a path for a copy of
the root (`Search::path_key_identifiers`): a self-signed signer whose key is
written otherwise than its configured root's is judged as self-issued, and
fails without an authorityKeyIdentifier; the decision covers it too. So does it cover
PATH-013's rule for a configured root (PATH-T016): the copies of a root are
found by the same comparison (`Anchor::same_key`), so a copy whose extension
does not decode and whose key is written another way does not fail the path.
And CRL-008 (`same_name_different_keys` in `engine/src/trust/revocation.rs`):
two issuers of one name on a path whose one key is written two ways count as
two keys, so when different CRLs decide under them and one names no key the
path is `ambiguous_issuer_keys`. That fails closed; no fixture has such a path.
