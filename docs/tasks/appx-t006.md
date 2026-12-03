# APPX-T006 fix: Decide whether an AppX manifest Publisher may separate its RDNs with a comma and a space

Record of **APPX-T006**, finished in PR #159. From PR #156 (APPX-T005).
The owner answered "A" on 2026-12-02: read Windows' Publisher grammar
exactly, in place of RFC 4514 (APPX `publisher` rule,
[appx-decisions.md](../appx-decisions.md#candidate-rules)).

## Today

rssig reads a manifest Publisher with the RFC 4514 reader of `x509-cert`,
after mapping Microsoft's Publisher keywords to OIDs (APPX `publisher` rule,
[appx.md](../appx.md#xml-identity-and-catalogs)). That reader splits RDNs on a
bare comma and keeps the space after it as part of the next key, so
`CN=a, O=b` fails as `invalid_appx` ("unsupported manifest publisher DN:
malformed OID") before any comparison. Only Publishers written without spaces
(`CN=a,O=b`) or with one RDN verify.

relic's signed sample `relic/functest/packages/App1_1.0.3.0_x64.appx` (relic
02c54d58; not committed) fails this way after APPX-T005. Its Publisher is
`PostalCode=ralph, T=ralph, OU=ralph, O=ralph, STREET=ralph, S=ralph, L=ralph,
C=CC, SERIALNUMBER=1234, CN=ralph`; a probe with the spaces removed matched
its signer's subject attribute for attribute (UTF8String and PrintableString
values), so the separator is the only thing in the way. The dependency
Publishers in the same manifest (`CN=Microsoft Corporation, O=Microsoft
Corporation, L=Redmond, S=Washington, C=US`) have the same form.

## What Microsoft documents

"Identity (Windows 8 package schema)",
https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/appxmanifestschema/element-identity
(updated 2021-09-20, read 2026-12-02), gives the canonicalization rules
Windows matches the Publisher by: "Multiple relative distinguished name (RDN)
entries are separated by a comma followed by a space (for example,
CN=JohnSmith, O=Contoso)." It also says the value is quoted, not escaped,
"only if it contains leading or trailing white space or one of the following
characters", that "Multivalued RDN are not allowed", and that "Object
identifiers (OIDs) with X.500 key names must use the X.500 key name (for
example, CN, not 2.5.4.3)". The Publisher pattern of both schema pages
separates RDNs with `, ` and admits no other separator.

## The question

Reading `, ` accepts packages rssig rejects today, so it is the owner's
(AGENTS.md, "Pre-1.0 flow"). Options to weigh: read Windows' form exactly
(`, ` separators, `"`-quoted values with `""`, no multi-valued RDNs) in place
of RFC 4514; accept both forms; or keep RFC 4514 only. Whether to stop
reading what Windows forbids (a bare comma, `+`, backslash escapes, a bare
dotted OID where a key name exists, and `=`, `"`, `<`, `>`, `;` or a later `#`
in an unquoted value) rejects more and may follow under the same answer.
APPX-T005 already refuses `OID.` for an OID with a key name and a leading `#`
under a keyword. x509-cert's own attribute names, read without regard to case
(`cn`, `st`, `title`, `postalcode`), still read, with a `#` hex value too
(`cn=#0c…` verifies where `CN=#0c…` fails); whether to stop reading them
belongs to the same answer.
