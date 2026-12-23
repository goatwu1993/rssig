# CRL-T130 fix: Read a distribution point name that x509-cert cannot decode when matching a partition's scope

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

Nor does such a partition ask a certificate of more than 16 issuer-relative
points for a name (CRL-010, LIMIT-T018), as OpenSSL's does: beside a full CRL
the certificate verifies here and OpenSSL refuses it.
`a_partition_whose_point_is_not_read_asks_for_no_name`
(`engine/src/trust/listed_points/tests.rs`) pins that, and reading the names changes it.

## Owner decision

2026-12-23, in the Claude conversation: "Read the names (Recommended)":
"Compare such names as OpenSSL does. Accepts more: such a list alone can clear
a certificate. Also rejects more: its revocations count. Pro: closes a gap
where rssig accepts a signer OpenSSL calls revoked. Con: a small name reader of
our own; changes rules CRL-013 and CRL-010." It approves changing both entries
(Decided, acceptance): the second of the two fixes below. OpenSSL 3a3f1356
compares an x400Address by its bytes (`crypto/x509/v3_genn.c:37`, `:122-123`).
A scope that is malformed, and not only of a form x509-cert cannot read, stays
unread.

## The two fixes weighed

Either changes Decided entries that pin acceptance. Today a listing in a CRL whose
issuingDistributionPoint does not decode does not revoke: that is CRL-013's
rule, decided by the owner in PR #60 to follow
OpenSSL, which scores such a point invalid, and Bouncy Castle, which skips
the CRL ([crl-t001.md](crl-t001.md)). `Coverage::of`
(`engine/src/trust/listed_points.rs`) implements it.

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
  that lists the signer revokes it beside a full CRL that clears it, and,
  asking for a name as a partition rssig reads may (CRL-010), it can fail
  the revocation check of a certificate of more than 16 issuer-relative
  points (above).

Either fix also changes what CRL-010's note says of a partition whose names
x509-cert cannot read: that what it lists does not count.
[boundaries.md](../boundaries.md) states today's rule twice, and both change
with it: "every named partition's listing counts and none decides on that
name", and that a name of such a form "does not decode" (true still of a
path's names, no longer of scope matching).

Only keeping today's behavior leaves both entries as they are.
