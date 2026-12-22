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
(`engine/src/trust.rs`) pins that, and the fix of this task changes it.
