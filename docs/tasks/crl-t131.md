# CRL-T131 docs: Record that a full CRL clears a certificate whose every distribution point carries reasons

Task detail for **CRL-T131** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

`crl-dp-reasons-full-crl` (claimed, no entry) verifies a signer whose only
point carries reasons with a full CRL, as Bouncy Castle does through its
assumed point (RFC3280CertPathUtilities.java:1837-1860 at e03fee0b). OpenSSL
3a3f1356 (and 3.0.13), measured, fails it with "unable to get certificate
CRL": the point's reasons narrow the full CRL's (`crl_crldp_check` :2186) and
no CRL adds the rest (`check_cert_crl` :1527). Write the entry, recording the
departure from OpenSSL (it accepts more), and attach the case. Found in
CRL-T126.
