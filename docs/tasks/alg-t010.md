# ALG-T010 fix: Report a SHA-1 SignerInfo digest and a SHA-1 timestamp imprint without `--allow-sha1` as `weak_algorithm`

Task detail for **ALG-T010** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. This part was added by PR #291 (CMS-T009), whose
round-6 review found it.

## An Authenticode SignerInfo is a case of its own

Since [CMS-018](../cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers),
an Authenticode signature names one digest algorithm: its signer's, which its
SpcIndirectDataContent digests the file with too. Without `--allow-sha1`, a
SHA-1 content digest is refused first, `weak_algorithm` at the format's digest
stage ([ALG-001](../alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given)).
So an Authenticode SignerInfo reaches its own SHA-1 check (`engine/src/cms.rs`,
"SHA-1 requires --allow-sha1", `invalid_signature` at `cms`) only over a
content digest that is not SHA-1, and CMS-018 rejects that signature with or
without the opt-in.

There the opt-in cannot help: the message's advice is wrong, and so would be
the remedy `docs/problems.md` gives `weak_algorithm` ("allow SHA-1 only through
the explicit `--allow-sha1` opt-in"). Decide that case apart from a timestamp
token's, a countersignature's and an RDP SignerInfo, where the opt-in does
help, and give its fixture and case (ALG-T001) a content digest of another
algorithm, so the case shows CMS-018 rejecting it once the opt-in is given.
