# CRL-T130 fix: Read a distribution point name that x509-cert cannot decode when matching a partition's scope (owner decision)

Task detail for **CRL-T130** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

CRL-010 decodes the issuingDistributionPoint, the certificate's
cRLDistributionPoints and its issuerAltName with x509-cert 0.2, whose
GeneralName has no x400Address. A partition naming its point that way, which
rssig's reader admits without reading the names, is read as out of scope, so
its listing does not count where OpenSSL's `GENERAL_NAME_cmp` matches it; an
issuerAltName that does not decode already fails closed (every named
partition's listing counts, none decides on it). Fail closed for the
issuingDistributionPoint too, or compare the names from their DER, so that
such an issuerAltName entry can also decide. The realistic case is a CA whose
name holds a UniversalString naming itself in the issuingDistributionPoint's
directoryName: x509-cert reads no UniversalString in an extension (PATH-T050),
so a newer issuer-named partition that revokes is ignored beside a full CRL,
where OpenSSL revokes. A point in the certificate's own cRLDistributionPoints
that does not decode already fails the path (PATH-013, PATH-T012). Found in
CRL-T126.

Either fix changes Decided entries that pin acceptance, so the task is asked
first (AGENTS.md "Pre-1.0 flow" item 1). Today a CRL whose
issuingDistributionPoint does not decode is never read for the certificate's
entries: that is CRL-013's rule, decided by the owner in PR #60 to follow
OpenSSL, which scores such a point invalid, and Bouncy Castle, which skips
the CRL ([crl-t001.md](crl-t001.md)). `listing_in_scope` and
`authority_for` (`engine/src/trust.rs`) implement it.

- **Failing closed** counts such a partition's listing with no name
  matched. It changes CRL-013's rule and adds the counterpart of CRL-010's
  sentence on an unreadable cRLDistributionPoints to CRL-010's rule; written
  into CRL-010 alone, the two entries would contradict each other. It
  rejects more, and for an issuingDistributionPoint that is malformed, not
  only one x509-cert cannot read, it departs from both references unless
  the fix tells the two apart.
- **Reading the names from their DER** and comparing them as CRL-010's rule
  says (a directoryName as CRL-041 compares names, any other GeneralName by
  its DER) lets such a partition decide, and lets such an issuerAltName
  entry decide. It changes CRL-013's rule and CRL-010's note ("none decides
  on it"), not CRL-010's rule; comparing a directoryName, such as the
  UniversalString case above, by its bytes instead would change CRL-010's
  rule too. It accepts
  more: such a partition alone then verifies a signer that fails today
  with `invalid_crl` (`issuing_distribution_point`, or
  `distribution_point_scope` for a certificate that names no point), an
  error a source may replace. It also rejects more: a newer such partition
  that lists the signer revokes it beside a full CRL that clears it.

Only keeping today's behavior leaves both entries as they are.
