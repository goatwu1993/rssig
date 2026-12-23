# TEST-T057 test: Find every spelling that decodes a name outside `set_order` and `universal_string`

Record of **TEST-T057**, finished in PR #374.

`decoded_out_of_order`, the scan of the source text LIMIT-T051 added, cannot
see a type `rustc` infers, an alias or a set built from members. The compiled
code can: `rustc --emit=mir`, stable, writes each call with its types resolved,
and wrote the same calls under 1.89, the supported minimum, as under 1.97.

## Task scope

```yaml
outcome: >-
  `make lint`, and so CI, fails when the engine's compiled library decodes a
  type that may hold a name, or builds a set from members, anywhere but at the
  sites it lists, a type `rustc` infers or that goes by an alias included, but
  for what TEST-T059 holds; before, a text scan found only the spellings it
  listed.
changelog: none
changes:
  - "`tests/repository/name_decoders.rs` (new): reads the MIR `rustc` writes for the engine's library, which names an inferred or aliased type as the type it is. A call or a function value, a returned one included, is reported, unless its function and callee are listed, when it is a decoder (a method of `der`'s `Decode`, DecodeValue, DecodeOwned or DecodePem, `Reader::decode`, `decode_as`, decode_into, decode_msg, `Reader::context_specific`, decode_explicit, decode_implicit, x509-cert's `TbsCertificate` `get` and `filter`, `load_pem_chain`, `try_from` or `try_into` giving a `ContextSpecific`, `AlgorithmIdentifier` or `SubjectPublicKeyInfo`) of a type not listed as holding no name, or builds a set (`try_from` or `try_into` giving a `SetOf`, `SetOfVec`, `RelativeDistinguishedName`, `RdnSequence` or `CertReq`, or taking attributes; `from_str` or `parse` of a type not known to build no set; `add`, `insert`, `insert_ordered`, `extend` or `from_iter` of a `SetOf` or `SetOfVec`; encode_from_string)"
  - "the same: a decode of a type parameter is reported too. The listed generic helpers that do not put RDNs in order (`report::decoded`, `as_type`) are judged at each instantiation, by the type named, and each must be found instantiated; the calls of `set_order`'s `extension_value` and `same`, which take a parameter too, are not judged"
  - "the same: the engine is read with all features, with each set `make lint-features` lints and as the product builds it (`retrieval`, no debug assertions), and a listed site must be found in one of them at least; no listed site is in an `impl` block, whose MIR name holds a line and column. A second test compiles a scratch crate with each spelling and requires each to be reported"
  - "the same: it requires the application to depend on none of `der`, `spki` and `x509-cert`, by `cargo metadata`, so that the engine is the only library to read; in `cargo test`, that reading has a test on constructed JSON, and `Cargo.lock` must hold the releases of `der`, `spki` and `x509-cert` whose decoders are named"
  - "`tests/repository.rs`: the module; `tests/repository/lint_doc.rs`, `without_the_callers_build`: shared with it"
  - "`Makefile`: the target `lint-decoders`, which `lint` runs. The two tests that compile are `#[ignore]`d, so `cargo test`, which would compile the engine again for each set, does not run them"
  - "`tests/repository/cycle.rs`: `make lint` runs `lint-decoders` and fails with it, and the target's filter selects both tests"
  - "`engine/src/tests/certificate_oids.rs`: the doc comment of `a_name_or_its_extension_is_decoded_only_in_order`, which points at the new check for what a text scan cannot see; `engine/src/set_order.rs`, the doc of `extension_value`: what pins it"
  - "`docs/testing.md`: what the check reads, what it lists and what it does not see"
  - "`TODO.md`: the entry of TEST-T057 leaves, TEST-T058 and TEST-T059 are opened, each with its line in `milestones/0.4.0.txt`"
must_not_change:
  - "any production code of either package"
  - "`a_name_or_its_extension_is_decoded_only_in_order`, which stays and passes: `cargo test` keeps its guard"
  - "the CI workflow files"
entries_read: [PATH-034]
entries_changed: []
cases: []
done_when:
  - "`make lint-decoders` passes on this tree"
  - "its scratch-crate test reports each spelling: inferred, `use` alias, `type` alias, function value, one lent as `&dyn Fn`, `Reader::decode`, `decode_as`, `TbsCertificate::get`, a name inside `Vec`, a type parameter, a listed generic instantiated with a name, `try_into` and `try_from` of a set, `insert`, `from_iter`, `parse`, `from_str`, a derived decoder; and none of the calls of a type that holds no name"
  - "with `let _: Result<x509_cert::name::Name, _> = ::der::Decode::from_der(&[]);` added to a production function of the engine, `make lint-decoders` fails and names the function"
  - "a listed site the compiled code no longer has fails it"
  - "`make lint` runs it, and its filter selects both tests: `tests/repository/cycle.rs`"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [LIB-T036, DOC-T040]
review: "sonnet: a test, a make target and comments; no production code, case or entry changes"
risk: "high: the Makefile and a repository check"
milestone: 0.4.0
checked_against: 47ae8cc 2026-12-23
```
