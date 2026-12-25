# MSIX/AppX format decisions

This index answers one question: **How is a MSIX/AppX file parsed and hashed for signing?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index). Two entries are numbered; the other rules are still the [candidate rules](#candidate-rules) below, which APPX-T001 numbers.

## Scope

MSIX/AppX packages and bundles: ZIP, block map, Publisher, bundle members.

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`, `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
- Whether a bundle's package has the bundle's signer is
  [POLICY-002](policy.md#policy-002-a-bundles-package-binds-to-the-bundle-by-a-signing-certificate-that-verified-on-both-sides),
  since the signature policy selects the signatures that bind; the candidate
  rule `publisher` reads one file's own Publisher and compares it with that
  file's signer.

## Sources

- [appx.md](appx.md)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics. Until APPX-T001 orders the index, a new entry takes the next free number.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [APPX-001](#appx-001-a-bundles-signature-parts-expand-to-at-most-4-mib-together) | A bundle's signature parts expand to at most 4 MiB together | Observed | acceptance |
| [APPX-002](#appx-002-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused) | XML whose namespaces and attributes cost too much to read is refused | Observed | acceptance |

## Tier 2: availability

### APPX-001: A bundle's signature parts expand to at most 4 MiB together

The signature part of a package or bundle, `AppxSignature.p7x` with its `PKCX`
header, may be stored compressed and expands to at most 4 MiB. The parts of a
bundle and of all its packages expand to at most 4 MiB together, the bundle's
own counted first and then each package's in manifest order. The package that
takes the sum past that fails the file before it is verified, under either
signature policy and with integrity only: `invalid_appx` at `appx`, message
`bundle packages' total signature size limit`, `details.bundle_package` naming
it. The check comes after that of the 256 MiB a bundle and its packages may
declare uncompressed, whose code and stage it shares, so a package past both
fails that one ([appx.md](appx.md#bundles)).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft: no document was found that limits the size of
    `AppxSignature.p7x` or the number of a bundle's packages (a search of
    learn.microsoft.com on 2026-12-23, not a reading of every page). The sizes
    found are the Store's, of whole files, in
    [App package requirements for MSIX app](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)
    (page updated 2026-08-24, read 2026-12-23), "Package format requirements",
    "Package size": ".msixbundle or .appxbundle: 25 GB maximum per bundle" and
    ".msix or .appx packages targeting Windows 10 or Windows 11: 25 GB maximum
    per package".
  - jsign cf5d2ce refuses a signature entry that declares more than 1 MiB
    (`jsign-core/src/main/java/net/jsign/appx/APPXFile.java:210`), one file at
    a time. osslsigncode 04c9aa7e refuses a compressed entry that declares
    more than 1 MiB and at least 100 times its compressed size
    (`appx.c:1929-1930`). relic 02c54d58 expands the entry with no limit
    (`lib/signappx/verify.go:167-183`) and verifies every package of a bundle
    with no count or size (`lib/signappx/bundle.go:95-103`). None bounds the
    signatures of a bundle together.
  - Written argument: the figure is rssig's own, and rejects bundles that no
    reference refuses for this. What a result, verified or failed, holds of
    certificates grows with the signatures as they expand (POLICY-003), not
    with the file, and up to 63 packages each bring a part. With only the 64
    reports of LIMIT-003 to hold it, a bundle of 501 KiB gave 5 GB of JSON and
    one of 925 KiB took over a minute and 7.9 GB of memory, on main at c191409
    (LIMIT-T050, `bundle_report_figures`, whose test at 7a5aca1 builds
    the file of 501 KiB). What one part may hold bounds them
    all instead, as one ZIP's 256 MiB bounds a bundle's packages (APPX-T013),
    so a bundle costs what one package can. It leaves 64 KiB for each of 64
    signatures, or 128 KiB for each of 32 with a timestamp, where a signature
    of this repository's fixtures takes about 3 KB.
- **Unit tests:** `a_bundle_and_its_packages_share_one_signature_cap`,
  `a_package_past_the_signature_cap_is_not_verified` and
  `the_expansion_cap_is_checked_before_the_signature_cap`
  (`engine/src/verify/appx.rs`); `a_signature_part_expands_to_at_most_4_mib`
  (`engine/src/tests/appx_fixtures.rs`: one part's own limit) and
  `a_bundle_is_verified_under_the_4_mib_signature_cap` (there: the cap
  `verify_bundle` passes, where the first three choose their own).
- **Note:** The cases' filler is an unsigned attribute, which counts here and
  is in no report: the bound is of what is expanded, not of what is listed.

### APPX-002: XML whose namespaces and attributes cost too much to read is refused

The content types, the block map, the manifest and the bundle manifest are
refused before they are parsed when their namespaces and attributes would take
the XML parser more than 1,048,576 **XML steps** and 16 for each octet
of the document, [counted from above](parser-bounds.md#the-count). The failure is that of other bad XML in the part,
`invalid_appx` at `appx`, or at `block_map` for the block map, under either
signature policy and with integrity only; a bundle's package is named in
`details.bundle_package`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft states no limit on the pages read ([quoted](parser-bounds.md#why-16-steps-an-octet)).
    [What's different in Windows 10](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/what-s-changed-in-windows-10)
    (updated 2026-05-15) lists 44 namespaces, which all may be in scope.
  - osslsigncode 04c9aa7e parses no XML (`appx.c:1277-1290`), jsign cf5d2ce matches a regular
    expression (`APPXFile.java:199-202`) and relic 02c54d58 parses with no limit
    (`lib/signappx/manifest.go:51-67`).
  - Written argument: the parser's time grows with the square of what a tag or
    a document declares: on main at f33acaf a package of 7 KB took 36 s and 125 MB. The
    figures are rssig's own and refuse what no reference does. 16 reads Microsoft's namespaces however they
    are declared again under their own prefixes, within [a stated time](parser-bounds.md#what-reading-xml-costs); 1,048,576 leave a small document room.
  - A format's XML limits belong to its index ([Boundaries](limit.md#boundaries)), so a `.wsf` has
    [WSH-001](wsh-decisions.md#wsh-001-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused).
- **Unit tests:** those of `engine/src/parse/xml.rs`, and
  `content_types_over_the_limit_are_refused` and
  `a_block_map_over_the_limit_is_refused` (`engine/src/tests/appx_fixtures.rs`).
- **Note:** The count holds for `roxmltree` 0.21.2, which the engine pins
  (BUILD-T066). What the parser reserves before it reads is LIMIT-T070's.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`. What each key means, and which part of it another index owns, is in [Format indexes](decisions.md#format-indexes).

- `hash`: the package digests and block-map hashes must match what was signed (`appx_digest_mismatch`, `block_hash_mismatch`).
- `publisher`: the package Publisher must match the signer. The Publisher is read by Microsoft's Identity Publisher grammar, not RFC 4514: RDNs separated by exactly a comma and a space, listed last first; each value unquoted (none of `,+="<>#;`, a backslash or a newline, no Unicode white space at either end) or, only where Windows quotes it, `"`-quoted with `""` for a quote and no line break; no multi-valued RDNs, backslash escapes or `#` hex values; at most 8192 characters. Each key is an attribute keyword of the manifest schema, matched with case and mapped to its OID: `CN`, `L`, `O`, `OU`, `E`, `C`, `S`, `STREET`, `T`, `G`, `I`, `SN`, `DC`, `SERIALNUMBER` and `OID.<oid>` in a Windows 8 package manifest (which fails on the others), and also `Description`, `PostalCode`, `POBox`, `Phone`, `X21Address` and `dnQualifier` in a Windows 10 package or bundle manifest (Microsoft documents no Windows 10 pattern; the owner's answer reads `PostalCode` in a Windows 10 package). `OID.` names only an OID no keyword of the schema names; no value is empty. Anything else fails as `invalid_appx`. The match itself is unchanged: attribute by attribute, string types normalized. Table, grammar, sources and departures: [appx.md](appx.md#xml-identity-and-catalogs). Cases `appx-publisher-keywords`, `appx-publisher-keyword-mismatch`, `appxbundle-publisher-keywords`, `appxbundle-publisher-keyword-mismatch`, `appx-publisher-keywords-2010`, `appx-publisher-keyword-2010-phone`, `appx-publisher-keyword-2010-postalcode`, `appx-publisher-keyword-empty`, `appx-publisher-hex`, `appx-publisher-oid-keyword`, `appx-publisher-trailing-escape`, `appx-publisher-relic`, `appx-publisher-quoted`, `appx-publisher-quoted-mismatch`, `appx-publisher-bare-comma`, `appx-publisher-escape`, `appx-publisher-multivalued`, `appx-publisher-lowercase`, `appx-publisher-oid-overflow`. Reading the keywords is Decided by owner, PR #156 (2026-12-02, in the Claude conversation, APPX-T005): "rssig reads an AppX/MSIX manifest Publisher DN that uses the attribute keywords Windows accepts there, so a validly signed package whose publisher uses them verifies instead of failing to parse." Reading Windows' grammar in place of RFC 4514 is Decided by owner, PR #159 (2026-12-02, in the Claude conversation, APPX-T006): asked "How should rssig read an AppX Publisher with more than one RDN?", the owner answered "A": read Windows' Publisher grammar exactly, accepting `, ` separators and `"`-quoted values with `""`, and rejecting a bare comma, `+`, backslash escapes, `#` hex values, unquoted values with `,+="<>#;`, key names outside the schema's keywords (lowercase and x509-cert-only names included) and a bare dotted OID. Decided without asking, as rejecting more: a backslash is refused anywhere, quoted or not, though the pattern reads one as a character, and a value with a newline, or a carriage return Windows would quote, has no spelling read, quoted (the pattern's `".*"`) or not (Windows quotes it, reading the Windows 8 page's "\n" as the newline character), though relic reads a newline, or a CR in a value it quotes (one with a character it quotes or an ASCII space at an edge), quoted, and otherwise a CR at an edge unquoted (both are APPX-T007); a quoted value that Windows would not quote (`CN="a"`), since Windows quotes only where it must and matches exactly, so each name has one spelling; an unquoted value with white space at an edge or a newline, which Windows quotes, taking white space as Unicode defines it since Microsoft does not say (which also reads such a value quoted, `CN="a\u{a0}"`, where relic, taking only an ASCII space, writes it unquoted); the empty quoted value `""`; and the pattern's 8192-character limit. Where relic 02c54d58 departs from the Windows 8 page (it also quotes `'`, takes only an ASCII space as edge white space, writes `UID`, ` + ` and an empty value as `""`), rssig follows Microsoft and refuses relic's spelling. An `OID.` key is read within the limits of the `const-oid` type rssig reads it into (three arcs or more, the first at most 2, the second at most 39, every later arc below 2^28, at most 39 bytes encoded), which rejects more than the pattern; before, a larger arc crashed rssig, and an arc such as 128 was read as another OID (now read as spelled, as the Decided `OID.<oid>` rule asks). Case `appx-publisher-oid-overflow`.
- `structure`: a malformed or unsupported package, bundle or block map fails closed (`invalid_appx`).
- `support`: supported layouts and signers verify, including signatures from independent producers (jsign, nfedera); timestamp controls are TSA-007. A manifest Identity without `ProcessorArchitecture` verifies and its report has no `processor_architecture` (case `cli-absent-values-appx-identity-without-a-processor-architecture`, APPX-T004), and a bundle Package entry without `Architecture` is `neutral` (case `appxbundle-entry-without-architecture-is-neutral`); case `appxbundle-architecture-default` shows the default is checked against the child package.
- `unsigned`: a package without `AppxSignature.p7x` is reported as `unsigned` at `appx`.
- `unsupported`: explicitly unsupported features are rejected, not ignored.
- `sip`: the signed content's SIP identity (type, UUID, version, reserved fields) and framing must be this format's; anything else is `malformed_cms`.
