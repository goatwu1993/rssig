# CRL-T033 refactor: Cache trust inputs and charge the remaining CRL work

Task detail for **CRL-T033** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. These are the parts of CRL-T005 that PR #80 did not change.
That PR prepares a name only when it is compared with different bytes, and
then once per value: once when a CRL is loaded and once per certificate
per candidate path, instead of once per pair. It also decodes each
configured root once per verification, and stops the CRL signature cache
from copying the issuer key on a hit.

- Done by LIMIT-T029 (PR #327), in the verification and not on the
  `TrustStore`: a verification's path searches, its retrieval rounds
  included, read each configured root and load each applicable CRL once
  (`TrustCache`, held by the verification's budget). Every search still
  charges the bytes eight times over to `hash_bytes` and `decoded_bytes`
  (`TrustStore::charge_loaded` in `engine/src/trust.rs`). Another
  verification with the same store reads it again; keeping what was read
  across verifications is what is left of this item.
- `LoadedCrl::load` copies each applicable CRL's bytes and tbsCertList, and
  reads every entry with rssig's CRL reader only to find its unsupported
  features (`rssig_crl::read`; before CRL-T093 webpki built an owned CRL,
  one map entry per revoked certificate, to do it). Borrow from the store
  instead.
- The path callback re-encodes and hashes every certificate on every
  candidate path (`evaluate_crls`), and prepares its issuer name there, with
  no charge. `IssuerKey::of` and `anchor_key` likewise build each issuer's
  `CertificateName` on every candidate path, preparing it again when a
  CRL's authorityKeyIdentifier spells the issuer differently. The CRL
  prefilter decodes, re-encodes and prepares a CRL's issuer, and
  `LoadedCrl::load` does it again; since LIMIT-T029 each does so once for a
  verification, not once for a search. Compute each of these once per
  certificate or CRL.
- Name preparation is not charged, and a prepared form is kept for as long
  as its value: each loaded CRL's issuer and authorityKeyIdentifier names,
  the prefilter's names and every `CertificateName`. Lower-cased text can
  be longer than its bytes. Charge it to `decoded_bytes` when it is first
  prepared.
- A CRL without nextUpdate is re-encoded twice (to check its encoding is
  canonical, then as a copy with a stand-in nextUpdate) and the copy read
  by rssig's CRL reader when the CRL is loaded, once for a verification since
  LIMIT-T029 (every search and retrieval round before), to
  judge it apart from nextUpdate (`rssig_crl::read` in
  `engine/src/trust/rssig_crl.rs`), uncharged. Cache the
  verdict per CRL or charge it.
- CRL signatures are charged to `budget.crypto`, but `signed_by` maps
  signature OIDs to digests with its own table. Verify them through the
  budgeted `ALGORITHMS` adapter instead. This may change which CRLs verify,
  so it needs fixtures.
- No case exhausts the budget with a large CRL or across retrieval rounds.
  Pin one.
