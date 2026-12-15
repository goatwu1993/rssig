# PATH-T060 fix: Reject a certificate whose distribution point has neither a distributionPoint nor a cRLIssuer

Record of **PATH-T060**, finished in PR #309, which added
[PATH-038](../path.md#path-038-a-distribution-point-with-neither-a-name-nor-a-crl-issuer-fails-the-path).

RFC 5280 section 4.2.1.13 forbids such a point, and OpenSSL 3a3f1356 rejects
the certificate (`setup_dp`, v3_purp.c:361-366, then `EXFLAG_INVALID`);
rssig's path checks only require the extension to decode, so the path is
accepted, and CRL-010 counts every named partition's listing for it. Rejecting
rejects more and follows OpenSSL and the RFC (Bouncy Castle sets the point aside
instead), so it is decided without asking (AGENTS.md "Pre-1.0 flow" item 2).
Found in the CRL-T126 review.
