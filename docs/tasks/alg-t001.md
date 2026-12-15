# ALG-T001 test: Complete cryptographic algorithm invariant coverage

Task detail for **ALG-T001** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Added by ALG-T002, which numbered the
[`ALG-` index](../alg.md).

## Paths the entries state and no case pins

[ALG-001](../alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given)
to ALG-008 state these from the code. Each needs a fixture, a case naming its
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
- [ALG-006](../alg.md#alg-006-an-rsa-key-is-accepted-whether-or-not-its-modulus-length-is-a-multiple-of-8)'s
  RSA key whose modulus length is not a multiple of 8 as an intermediate's
  key over a certificate and a CRL, and as the key of a timestamp signer and
  of an RDP signer: its cases pin only a root's key and a file signer's.
- [ALG-007](../alg.md#alg-007-an-rsa-signature-is-exactly-as-many-octets-as-its-modulus)'s
  RSA signature of another length than the modulus's octets as a
  certificate's, a CRL's, a timestamp signer's and an RDP signer's signature
  in a file: its cases pin a PE file signer's, and a unit test both decoders
  (`verify_spki` and the certificate check) outside a file.
- [ALG-008](../alg.md#alg-008-an-rsa-signatures-integer-is-below-its-modulus)'s
  RSA signature whose integer is not below the modulus as a certificate's, a
  CRL's, a timestamp signer's and an RDP signer's signature in a file: its
  cases pin a PE file signer's, and a unit test both decoders outside a file.
- An RSA key of 2041 to 2047 bits, under ALG-002's minimum by its bit length
  but not by its octet length (ring rounds up to octets before its minimum,
  ALG-006's Sources), as a signer's and a CA's key: `weak_algorithm`, with
  `details.key_bits`, for the signer.
