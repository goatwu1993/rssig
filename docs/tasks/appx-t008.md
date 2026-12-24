# APPX-T008 fix: Never match a manifest Publisher value to a signer attribute that is not a string

Task detail for **APPX-T008**. From the APPX-T006 review, extended in the
LIB-T015 review (PR #176).

## Today

The Publisher comparison (`engine/src/appx.rs`, `publisher`) writes a signer
attribute value it cannot decode as a string as `<tag>:<hex>`, the tag in the
`der` crate's `Debug` spelling. A Publisher value spelled that way
(`OID.1.2.3.4=Tag(0x04: OCTET STRING):6162`) therefore matches a signer whose
1.2.3.4 attribute is the OCTET STRING `ab`. The unit test
`publisher_match_of_an_undecoded_signer_attribute_is_unchanged` pins this
today; the fix flips the first row of its table (the
`Tag(0x04: OCTET STRING)` spelling) to `false`.

Since LIB-T015 the report's `asn1_tag` is a documented name (`octet_string`),
a spelling the comparison never uses. Since LIMIT-T053 a mismatch names the
signer by its subject's text and SHA-256 (PATH-042), and shows no `asn1_tag`.

## To do

- Treat an undecoded value on either side as a mismatch.
- Add a fixture whose signer holds a non-string attribute, with a case that
  pins the mismatch and, in a `cli-report-vocabulary-*`
  case, the attribute's non-string `asn1_tag` (`octet_string`) and
  `raw_value_hex`: `tests/cases.json` pins string tags only today.
- Drop the `Debug` spelling from `canonical` in `engine/src/appx.rs`, and the
  refusal of undecoded values in `canonical_name`
  (`engine/src/tests/appx_fixtures.rs`) if the new fixture needs it.
