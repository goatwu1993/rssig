# MSIX/AppX format decisions

**Skeleton.** This index is not numbered yet. It answers one question: **How is a MSIX/AppX file parsed and hashed for signing?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index).

## Scope

MSIX/AppX packages and bundles: ZIP, block map, Publisher, bundle members.

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`, `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.

## Sources

- [appx.md](appx.md)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`. What each key means, and which part of it another index owns, is in [Format indexes](decisions.md#format-indexes).

- `hash`: the package digests and block-map hashes must match what was signed (`appx_digest_mismatch`, `block_hash_mismatch`).
- `publisher`: the package Publisher must match the signer. The Publisher is read with the attribute keywords of its manifest schema's Identity Publisher pattern, each mapped to its OID: `CN`, `L`, `O`, `OU`, `E`, `C`, `S`, `STREET`, `T`, `G`, `I`, `SN`, `DC`, `SERIALNUMBER` and `OID.<oid>` in a Windows 8 package manifest (which fails on the others), and also `Description`, `PostalCode`, `POBox`, `Phone`, `X21Address` and `dnQualifier` in a Windows 10 package or bundle manifest (Microsoft documents no Windows 10 pattern; the owner's answer reads `PostalCode` in a Windows 10 package). `OID.` names only an OID no keyword of the schema names; a keyword's value is never empty or `#` hex, and no value ends in an unfinished escape. The empty-value and escape rules reject some Publishers main read (`CN=`, `CN=a\`), decided without asking, as `#` hex under a keyword is. The match itself is unchanged. Table, sources and departures: [appx.md](appx.md#xml-identity-and-catalogs). Cases `appx-publisher-keywords`, `appx-publisher-keyword-mismatch`, `appxbundle-publisher-keywords`, `appxbundle-publisher-keyword-mismatch`, `appx-publisher-keywords-2010`, `appx-publisher-keyword-2010-phone`, `appx-publisher-keyword-2010-postalcode`, `appx-publisher-keyword-empty`, `appx-publisher-hex`, `appx-publisher-oid-keyword`, `appx-publisher-trailing-escape`. Reading the keywords is Decided by owner, PR #156 (2026-12-02, in the Claude conversation, APPX-T005): "rssig reads an AppX/MSIX manifest Publisher DN that uses the attribute keywords Windows accepts there, so a validly signed package whose publisher uses them verifies instead of failing to parse." Whether RDNs separated by `, ` are read is APPX-T006.
- `structure`: a malformed or unsupported package, bundle or block map fails closed (`invalid_appx`).
- `support`: supported layouts and signers verify, including signatures from independent producers (jsign, nfedera); timestamp controls are TSA-007.
- `unsigned`: a package without `AppxSignature.p7x` is reported as `unsigned` at `appx`.
- `unsupported`: explicitly unsupported features are rejected, not ignored.
- `sip`: the signed content's SIP identity (type, UUID, version, reserved fields) and framing must be this format's; anything else is `malformed_cms`.
