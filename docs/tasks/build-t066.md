# BUILD-T066 build: Move to roxmltree 0.21.3 without refusing a `.wsf` that opens with `<?XML ... ?>`

Task detail for **BUILD-T066** in [TODO.md](../../TODO.md). Found in LIMIT-T058, which pinned
`roxmltree` to 0.21.2, the version the count of
[APPX-015](../appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused) is derived for.

## Task form

```yaml
goal: "rssig builds with `roxmltree` 0.21.3 or later, still reads a `.wsf` that opens with `<?XML ... ?>`, and the exact pin is gone."
facts:
  - fact: "0.21.3 refuses the opening `<?XML ... ?>` that Microsoft documents for a `.wsf`, a repeated `xmlns` and a surrogate reference; 0.21.2 reads them"
    source: "the case `wsh-010-declaration-in-capitals`; the diff of its source"
    reason: moving as it is rejects more
  - fact: it reads nothing that 0.21.2 refuses
    source: 12 million generated documents and the diff of its source, in LIMIT-T058
    reason: the move accepts nothing new
  - fact: "it still copies an element's namespaces: 5,000 took 952 MB and 2.4 s, and 65,535 attributes in one element 8 s"
    source: runs of the parser alone, 2026-12-24, in LIMIT-T058
    reason: the limit of APPX-015 stays needed
  - fact: the count of APPX-015 is derived for 0.21.2
    source: "the module documentation of `engine/src/parse/xml.rs`; `engine/tests/xml_reader.rs` holds the pin"
    reason: it is derived again for the new source
  - fact: "0.21.2 reserves 72 octets for each `<` and `=`, which APPX-017 bounds; 0.21.3 reserves otherwise"
    source: "`parse` in its `src/parse.rs`; `what_the_parser_reserves_is_bounded`"
    reason: that figure is derived again too
change:
  - derive the count again from the source of 0.21.3, term by term, and run it against a copy of the parser that counts
  - keep reading the `<?XML ... ?>` opening
  - "end the exact pin in `engine/Cargo.toml` and the test that holds it"
done_when:
  - "`wsh-010-declaration-in-capitals` still verifies"
  - the count is never below the steps of the counting parser, on generated documents
ask: []
waits_for: []
```
