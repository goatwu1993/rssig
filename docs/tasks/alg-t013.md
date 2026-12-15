# ALG-T013 fix: Give the rule that an RSA signature is one modulus long in octets an entry, and pin it with a case

Record of **ALG-T013**, finished in PR #304. Found in the review of PR #285
(ALG-T004). The rule is
[ALG-007](../alg.md#alg-007-an-rsa-signature-is-exactly-as-many-octets-as-its-modulus).

## Today

rssig rejects an RSA signature whose length is not the modulus's in octets,
for every key (rsa 0.9.10 `src/pkcs1v15.rs:212`), on both decoders
(`verify_spki` and `RustCryptoAlgorithm`). Only
[ALG-006](../alg.md#alg-006-an-rsa-key-is-accepted-whether-or-not-its-modulus-length-is-a-multiple-of-8)'s Note and the
unit test `a_2052_bit_signature_is_257_octets_and_no_other_length_verifies`
(for a 2052-bit key) record it.

## The references

RFC 8017 section 8.2.2 step 1 and OpenSSL 3a3f1356 (`crypto/rsa/rsa_sign.c:352`)
require exactly k octets. bc-java e03fee0b bounds only a longer input
(`RSACoreEngine.java:96-103`) and checks the decoded block's length, not the
signature's (`crypto/encodings/PKCS1Encoding.java:391-394`), so it accepts a
shorter encoding of the same integer.

## To do

Audit the indexes (ALG-005 and CMS-002 are near), then state the rule in an
Observed entry, or a clause of one, with a case naming it, and record the
departure from Bouncy Castle there.
