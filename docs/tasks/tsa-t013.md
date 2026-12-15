# TSA-T013 fix: Keep a timestamp valid when its TSA certificate is revoked after genTime for a reason that states no compromise

Task detail for **TSA-T013** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. The owner answered TIME-T012's second question on
2026-12-15 in the Claude conversation: yes, in its own task (PR #282).

Today any current listing of a certificate on the TSA's chain rejects every
file that TSA timestamped (TIME-012, TIME-015 leaves the TSA chain out). RFC
3161 section 4 item 1 says a TSA that is no longer used SHALL be revoked, and
keeps tokens made before the revocation valid when the reasonCode is
unspecified, affiliationChanged, superseded or cessationOfOperation; with no
reasonCode, or keyCompromise (item 2), no token of that key can be trusted.
Microsoft's Authenticode specification turns revocation checking of the
timestamping certificate off by default (time-t013.md, F12).

What the entry must argue: genTime is signed by the key whose revocation is
judged, so a compromised key could backdate it; RFC 3161 relies on the
reason for that. TIME-015 keeps unspecified revoking for the signer; whether
the TSA follows RFC 3161 there or TIME-015 is part of the rule to write.
Accepting more, so compare with OpenSSL 3a3f1356 and Bouncy Castle e03fee0b
first, and reuse TIME-015's conditions across CRLs.
