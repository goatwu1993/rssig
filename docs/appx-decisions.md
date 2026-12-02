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
- `publisher`: the package Publisher must match the signer. The Publisher is read by Microsoft's Identity Publisher grammar, not RFC 4514: RDNs separated by exactly a comma and a space, listed last first; each value unquoted (none of `,+="<>#;`, a backslash or a newline, no Unicode white space at either end) or, only where Windows quotes it, `"`-quoted with `""` for a quote and no line break; no multi-valued RDNs, backslash escapes or `#` hex values; at most 8192 characters. Each key is an attribute keyword of the manifest schema, matched with case and mapped to its OID: `CN`, `L`, `O`, `OU`, `E`, `C`, `S`, `STREET`, `T`, `G`, `I`, `SN`, `DC`, `SERIALNUMBER` and `OID.<oid>` in a Windows 8 package manifest (which fails on the others), and also `Description`, `PostalCode`, `POBox`, `Phone`, `X21Address` and `dnQualifier` in a Windows 10 package or bundle manifest (Microsoft documents no Windows 10 pattern; the owner's answer reads `PostalCode` in a Windows 10 package). `OID.` names only an OID no keyword of the schema names; no value is empty. Anything else fails as `invalid_appx`. The match itself is unchanged: attribute by attribute, string types normalized. Table, grammar, sources and departures: [appx.md](appx.md#xml-identity-and-catalogs). Cases `appx-publisher-keywords`, `appx-publisher-keyword-mismatch`, `appxbundle-publisher-keywords`, `appxbundle-publisher-keyword-mismatch`, `appx-publisher-keywords-2010`, `appx-publisher-keyword-2010-phone`, `appx-publisher-keyword-2010-postalcode`, `appx-publisher-keyword-empty`, `appx-publisher-hex`, `appx-publisher-oid-keyword`, `appx-publisher-trailing-escape`, `appx-publisher-relic`, `appx-publisher-quoted`, `appx-publisher-quoted-mismatch`, `appx-publisher-bare-comma`, `appx-publisher-escape`, `appx-publisher-multivalued`, `appx-publisher-lowercase`, `appx-publisher-oid-overflow`. Reading the keywords is Decided by owner, PR #156 (2026-12-02, in the Claude conversation, APPX-T005): "rssig reads an AppX/MSIX manifest Publisher DN that uses the attribute keywords Windows accepts there, so a validly signed package whose publisher uses them verifies instead of failing to parse." Reading Windows' grammar in place of RFC 4514 is Decided by owner, PR #159 (2026-12-02, in the Claude conversation, APPX-T006): asked "How should rssig read an AppX Publisher with more than one RDN?", the owner answered "A": read Windows' Publisher grammar exactly, accepting `, ` separators and `"`-quoted values with `""`, and rejecting a bare comma, `+`, backslash escapes, `#` hex values, unquoted values with `,+="<>#;`, key names outside the schema's keywords (lowercase and x509-cert-only names included) and a bare dotted OID. Decided without asking, as rejecting more: a backslash is refused anywhere, quoted or not, though the pattern reads one as a character, and a value with a newline, or a carriage return Windows would quote, has no spelling read, quoted (the pattern's `".*"`) or not (Windows quotes it, reading the Windows 8 page's "\n" as the newline character), though relic reads a newline, or a CR in a value it quotes (one with a character it quotes or an ASCII space at an edge), quoted, and otherwise a CR at an edge unquoted (both are APPX-T007); a quoted value that Windows would not quote (`CN="a"`), since Windows quotes only where it must and matches exactly, so each name has one spelling; an unquoted value with white space at an edge or a newline, which Windows quotes, taking white space as Unicode defines it since Microsoft does not say (which also reads such a value quoted, `CN="a\u{a0}"`, where relic, taking only an ASCII space, writes it unquoted); the empty quoted value `""`; and the pattern's 8192-character limit. Where relic 02c54d58 departs from the Windows 8 page (it also quotes `'`, takes only an ASCII space as edge white space, writes `UID`, ` + ` and an empty value as `""`), rssig follows Microsoft and refuses relic's spelling. An `OID.` key is read within the limits of the `const-oid` type rssig reads it into (three arcs or more, the first at most 2, the second at most 39, every later arc below 2^28, at most 39 bytes encoded), which rejects more than the pattern; before, a larger arc crashed rssig, and an arc such as 128 was read as another OID (now read as spelled, as the Decided `OID.<oid>` rule asks). Case `appx-publisher-oid-overflow`.
- `structure`: a malformed or unsupported package, bundle or block map fails closed (`invalid_appx`).
- `support`: supported layouts and signers verify, including signatures from independent producers (jsign, nfedera); timestamp controls are TSA-007.
- `unsigned`: a package without `AppxSignature.p7x` is reported as `unsigned` at `appx`.
- `unsupported`: explicitly unsupported features are rejected, not ignored.
- `sip`: the signed content's SIP identity (type, UUID, version, reserved fields) and framing must be this format's; anything else is `malformed_cms`.
