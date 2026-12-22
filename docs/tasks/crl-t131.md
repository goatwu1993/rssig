# CRL-T131 docs: Record that a full CRL clears a certificate whose every distribution point carries reasons

Record of **CRL-T131**, finished in PR #334.

The case `crl-dp-reasons-full-crl` was claimed with no entry: it verifies a
signer whose only point carries reasons with a full CRL, which OpenSSL fails
with "unable to get certificate CRL" and Bouncy Castle accepts. The rule is
[CRL-066](../crl.md#crl-066-a-full-crl-covers-every-revocation-reason-whatever-reasons-the-certificates-points-carry)
(Observed), which records the departure from OpenSSL; the case is now
`crl-066-full-crl-clears-a-reasons-point`. No verdict moved. Found in
CRL-T126.
