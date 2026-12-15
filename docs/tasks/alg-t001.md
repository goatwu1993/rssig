# ALG-T001 test: Complete cryptographic algorithm invariant coverage

Task detail for **ALG-T001** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Added by ALG-T002, which numbered the
[`ALG-` index](../alg.md).

## Paths the entries state and no case pins

[ALG-001](../alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given)
to ALG-005 state these from the code. Each needs a fixture, a case naming its
entry and a named test:

- SHA-1 page hashes without the opt-in (`weak_algorithm` at `page_hashes`).
- A SHA-1 SignerInfo digest outside RDP, and in a timestamp token's or
  countersignature's SignerInfo, and a SHA-1 timestamp messageImprint, without
  the opt-in (their code is decided by ALG-T010). An Authenticode SignerInfo
  case has a content digest that is not SHA-1 and so also breaks CMS-018
  (PR #291); its fixture and case say so.
- A SHA-1 certificate or CRL signature with the opt-in, and an RSA key below
  2048 bits in a certificate or CRL.
- SHA-224, SHA-3 and MD5 as a digest (ALG-004).
- A digest algorithm with parameters other than absent or NULL, in a
  SignerInfo, digestAlgorithms, SpcIndirectData and messageImprint (generic
  errors, which differ in a timestamp token: see the cms-security.md row).
- ECDSA with SHA-1 as a signer's signature, and an RSA-PSS or other unlisted
  signature identifier with parameters (`invalid_signature`, "unsupported
  signature parameters") and without (`unsupported_algorithm`), ALG-005.
- An MSIX/AppX package signed with a SHA-1 package digest, with and without the
  opt-in (`unsupported_algorithm` at `package_digest`, ALG-004).
