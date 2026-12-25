# ALG-T012 fix: Decide the RSA modulus and public exponent limits rssig applies, and pin them (owner decision)

Task detail for **ALG-T012** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in the review of PR #285 (ALG-T004).

## Today

Both of rssig's RSA decoders (`verify_spki` for a signer's or a CRL's
signature, `RustCryptoAlgorithm` for a certificate's) build the key with the
`rsa` crate's `RsaPublicKey::new`, which rejects, for a signer's key and a
CA's alike (rsa 0.9.10 `src/key.rs:168-174`, checked at `:505-530`):

- a modulus over 4096 bits (`MAX_SIZE`), so an 8192-bit root fails;
- a public exponent over 2^33 - 1 (`MAX_PUB_EXPONENT`) or below 2
  (`MIN_PUB_EXPONENT`, so 1 fails; the odd-exponent rule also rejects 2, so
  the smallest accepted is 3).

[ALG-006](../alg.md#alg-006-an-rsa-key-is-accepted-whether-or-not-its-modulus-length-is-a-multiple-of-8) and
[boundaries.md](../boundaries.md) state these limits as today's behavior; no
entry decides them and no case pins them.

## The references

- OpenSSL 3a3f1356 reads a modulus up to 16384 bits
  (`OPENSSL_RSA_MAX_MODULUS_BITS`, `crypto/rsa/rsa_ossl.c:711`), requires an
  exponent below the modulus (`:716-719`) and bounds it at 64 bits only above
  a 3072-bit modulus (`include/openssl/rsa.h:51-56`, `rsa_ossl.c:722-727`); it
  reads an exponent of 1.
- bc-java e03fee0b reads a modulus up to 16384 bits
  (`RSAKeyParameters.java:71-75`), requires an odd exponent (`:37-40`) and
  sets no other exponent bound; it reads an exponent of 1.

## To do

Keep each limit (an Observed entry in the ALG index with a case at each side
of it, the agent's call) or raise it to the references' (accepts more: the
owner's, AGENTS.md, "Ask the owner first". ALG-T001's "excessive key sizes" is this
task's for RSA.
