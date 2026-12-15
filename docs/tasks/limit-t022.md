# LIMIT-T022 fix: Charge PATH-007's reading of configured roots to the verification budget

Task detail for **LIMIT-T022** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

For an Authenticode signer without an extKeyUsage (PATH-007, PATH-T054, PR
#290), `roots_with_eku` (`TrustStore::verify_with_policy`) reads every
configured root for an extKeyUsage, compares each root
with those that carry one by key alone, and clones the carriers it maps,
and `check_eku_free` compares each intermediate's key with them; with
revocation off it also decodes every root (`decoded_roots`), as revocation
already does. Only the eightfold `charge_loaded` reservation covers this, and
no test counts it; with a large system store and many nested signatures it
grows with roots times signatures. LIMIT-T012 is the same gap for CRL-053's
reading of root KeyUsage. Found in PR #290's review (rounds 3 to 7).
