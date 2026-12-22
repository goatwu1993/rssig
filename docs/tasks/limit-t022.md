# LIMIT-T022 fix: Charge PATH-007's reading of configured roots to the verification budget

Record of **LIMIT-T022**, finished in PR #<n>: LIMIT-T027 removed the
verification's budget, so there is nothing to charge the reading to. What
follows is the state before.

For an Authenticode signer without an extKeyUsage (PATH-007, PATH-T054, PR
#290), `roots_with_eku` (`TrustStore::verify_with_policy`) reads every
configured root for an extKeyUsage, compares each root
with those that carry one by key alone, and clones the carriers it maps,
and `check_eku_free` compares each intermediate's key with them; with
revocation off it also decodes every root, as revocation
already does. Only the eightfold `charge_loaded` reservation covers this.
Since LIMIT-T029 (PR #327) a verification decodes the roots, reads them for
an extKeyUsage and maps the carriers once for all its path searches
(`an_eku_free_signer_without_revocation_reads_the_roots_once` counts it);
what still repeats for each candidate path is `check_eku_free`'s comparison
of each intermediate's key. Before, it grew with roots times signatures. LIMIT-T012 is the same gap for CRL-053's
reading of root KeyUsage. Found in PR #290's review (rounds 3 to 7).
