# Trust-loading decisions

Numbered decisions behind what becomes a configured root or CRL. The entry format, Status values and how cases name an entry are defined in [Decision indexes](decisions.md). This index answers one question: **What becomes a configured root or CRL?** The rule for placing a decision is in [Which index](decisions.md#which-index).

## Scope

Loading roots and CRLs from files and the system store: accepted encodings, duplicates, empty and malformed input, atomic failure, and how a failed load is reported.

## Boundaries

- How a loaded root is used is `PATH-` (a configured root is a key: PATH-001, PATH-011); how a loaded CRL is used, authenticated and kept fresh is `CRL-`. Loading checks a CRL's syntax only.
- Which OIDs and which encodings the path builder reads in a root (PATH-016, PATH-017, PATH-033) are `PATH-` rules; this index states that a root the builder cannot read is refused when it is loaded (TRUST-003), not what makes it unreadable.
- Counts of loaded roots and CRLs, and the bytes read for them, are `LIMIT-` (LIMIT-006, [host limits](host-limits.md)); a duplicate adds to the bytes read but not to the loaded counts or retained bytes (TRUST-007).
- An input file to verify that cannot be read is `CLI-` (`read_failed`); a root or CRL file that cannot be read is here (TRUST-008).
- What the operating system's roots are trusted for, and whether `--system-roots` should trust fewer of them, is TRUST-T003; this index decides only that an enumeration is taken whole or refused whole (TRUST-005).

## Sources

- [trust-loading.md](trust-loading.md) (TRUST-T001)
- RFC 5280 section 6.1.1 (d): trust anchor information is a name and a public key, optionally with constraints; it says nothing of how a verifier obtains or loads it.
- OpenSSL 3a3f1356 (`crypto/x509/by_file.c`, `crypto/x509/x509_lu.c`, `crypto/x509/x509_d2.c`, `crypto/pem/pem_lib.c`) and bc-java e03fee0b (`prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/CertificateFactory.java` and `PEMUtil.java`), read at those commits for this index. Line numbers below are for them. bc-java has no trust store of its own: a caller builds the `TrustAnchor` set (`pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:148`), so its loaders are the certificate factory's.

Microsoft documents no rule for how a verifier reads a root or a CRL file (Windows keeps its own certificate stores), and RFC 5280 states none, so every entry here is Observed; the references agree on one part of TRUST-006 only, and rssig departs from them at its edges. Where a reference accepts input rssig refuses (preambles, other labels, trailing text, a half-loaded bundle), rssig is the stricter, as AGENTS.md ("Fail closed for malformed/unsupported data") asks; each such entry says so.

## Order

Entries are numbered from most to least important, in the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics; within a tier, Decided entries come before Observed ones. A new entry takes the next free number, whatever its tier.

1. **Fail-open:** a broken rule would load part of a bad input, ignore input, trust a root the builder cannot read, or run on a source that supplied nothing: TRUST-001 to TRUST-005.
2. **Availability:** a broken rule would refuse a root or CRL file that is valid: TRUST-006 and TRUST-007.
3. **Result diagnostics:** the error a caller matches; both outcomes reject: TRUST-008.

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [TRUST-001](#trust-001-a-root-or-crl-input-loads-whole-or-not-at-all) | A root or CRL input loads whole or not at all | Atomicity | Observed | acceptance |
| [TRUST-002](#trust-002-a-pem-input-holds-only-complete-blocks-of-its-own-label-and-a-der-input-is-one-object) | A PEM input holds only complete blocks of its own label, and a DER input is one object | Encoding | Observed | acceptance |
| [TRUST-003](#trust-003-a-root-the-path-builder-cannot-read-as-an-anchor-is-refused-when-it-is-loaded) | A root the path builder cannot read as an anchor is refused when it is loaded | Roots | Observed | acceptance |
| [TRUST-004](#trust-004-an-empty-or-whitespace-only-input-is-refused) | An empty or whitespace-only input is refused | Encoding | Observed | acceptance |
| [TRUST-005](#trust-005-an-operating-system-root-enumeration-is-taken-whole-or-refused-whole) | An operating-system root enumeration is taken whole or refused whole | System roots | Observed | acceptance |
| [TRUST-006](#trust-006-a-pem-input-of-several-blocks-loads-with-ascii-whitespace-around-its-blocks) | A PEM input of several blocks loads, with ASCII whitespace around its blocks | Encoding | Observed | acceptance |
| [TRUST-007](#trust-007-an-exact-duplicate-is-loaded-once-and-a-distinct-certificate-of-the-same-key-is-kept) | An exact duplicate is loaded once, and a distinct certificate of the same key is kept | Duplicates | Observed | acceptance |
| [TRUST-008](#trust-008-a-failed-load-is-a-configuration-error-not-a-verification-result) | A failed load is a configuration error, not a verification result | Reporting | Observed | diagnostics |

## Tier 1: fail-open

### TRUST-001: A root or CRL input loads whole or not at all

A root input (`--roots`, `TrustStore::add_roots`) or a CRL input (`--crl`, `add_crl`) is one load. Every entry in it, a PEM block or the one DER object, is decoded and checked before anything is added, so one entry that fails refuses the whole input wherever it stands, before or after valid ones, and the store holds what it held before the call. A later load that fails does not undo an earlier one that succeeded, and the CLI stops before it verifies any file (TRUST-008).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a bundle that loaded in part would trust, or take revocation evidence from, some of what the caller supplied while the rest is missing without a word; the caller would verify against a store it did not mean. AGENTS.md: "Fail closed for malformed/unsupported data".
  - OpenSSL (`crypto/x509/by_file.c`) is not atomic: `X509_load_cert_file_ex` adds each certificate to the store as it reads it (line 136) and, when a later block fails, returns 0 with the earlier ones kept (lines 117 to 152); `X509_load_crl_file` does the same for CRLs (lines 192 to 216). rssig keeps nothing of a refused input.
  - bc-java refuses a block that fails to decode, as rssig does: `engineGenerateCertificates` (`CertificateFactory.java:286` to `302`) fills a list and a block that fails throws out of the loop, so the caller holds no collection. It returns the certificates already read when only junk follows them (TRUST-002).
- **Unit tests:** `failed_root_bundle_cannot_partially_establish_trust` and `failed_crl_bundle_cannot_partially_supply_revocation` (`engine/tests/trust_loading.rs`), `pem_bounds_and_der_trailing_data_are_rejected_without_mutation` (`engine/src/trust/loading.rs`), `mixed_and_trailing_root_input_is_rejected` and `mixed_and_trailing_crl_input_is_rejected` (`tests/cli/trust_loading.rs`).
- **Note:** Loading checks syntax only: a CRL that is forged, stale, unsupported or unrelated loads, and verification fails closed on it later (`crl-bundle-forged`, CRL-). The cases put the bad entry first and second, each in a roots bundle and a CRL bundle; `root-bundle-trailing.pem` and `root-bundle-unsupported.pem` pin the same atomicity through TRUST-002 and TRUST-003.

### TRUST-002: A PEM input holds only complete blocks of its own label, and a DER input is one object

An input that starts with `-----BEGIN` is PEM and is read as a run of complete blocks, `CERTIFICATE` for roots and `X509 CRL` for CRLs, whose Base64 lines are 64 characters wide, with nothing but ASCII whitespace around them (TRUST-006). The first thing in it that is not such a block refuses the whole input (TRUST-001) as `InvalidEncoding` at that block's one-based position: a block of another label (a CRL given to `--roots`, a certificate given to `--crl`), an unterminated block, a block whose body is not Base64, does not decode or is wrapped at another width than 64 (a 76-column block, which a reference reads), text between blocks, and any byte after the last block (one non-whitespace byte is enough). An input that does not start with `-----BEGIN`, text before the first block included, is read as DER and must be exactly one certificate or CRL, with no prefix and no byte after it.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: what the file holds beyond a certificate or a CRL is not rssig's to guess at, and a stray block of the wrong kind in a bundle is most often the wrong file. A tolerant reader is a reader that loads less than the caller wrote without saying so (AGENTS.md, "Fail closed").
  - The width is RFC 7468 section 2's: a generator wraps its Base64 lines at 64 characters, and a parser may read other widths, which rssig's PEM reader (the `der` crate) does not. OpenSSL reads a line longer than its 255-byte buffer in pieces (`pem_lib.c:763`, `852` to `867`, `partial_line_read`; the body's lines are appended to one buffer, `pem_lib.c:914`, and decoded once by `EVP_DecodeUpdate`, `pem_lib.c:989` to `993`, which keeps only Base64 characters whatever the line breaks, `crypto/evp/encode.c:314` to `358`, and `openssl x509` 3.0.13 run on the root wrapped at 76, 100, 255 and 400 columns and on one line reads them all) and bc-java concatenates the lines of the body whatever their width (`PEMUtil.java:145` to `160`), so both read a 76-column block rssig refuses (TRUST-T005 decides whether it should).
  - Departure from both references, which accept more. OpenSSL skips every line before a `BEGIN` line (`crypto/pem/pem_lib.c:798`) and every block of another name (`pem_lib.c:259`, `check_pem`), and ends a file that has already yielded a certificate, successfully, when the rest has no `BEGIN` line of the name it reads (`pem_lib.c:259` skips the others; `by_file.c:121` to `123`, `PEM_R_NO_START_LINE` with `count > 0`; a later malformed block fails); a DER certificate is read with `d2i_X509_bio`, which leaves trailing bytes unread (`by_file.c:154`). bc-java skips lines before a header (`PEMUtil.java:125` to `139`), accepts `X509 CERTIFICATE` and `PKCS7` blocks as well (`PEMUtil.java:44` and `45`), and "if we do read some certificates we'll return them even if junk at end of file" (`CertificateFactory.java:295`). Both do refuse an unterminated block (`PEMUtil.java:164`; OpenSSL `PEM_R_BAD_END_LINE` at the end of the input, `pem_lib.c:853` and `854`; `openssl crl2pkcs7` 3.0.13 run on `root-bundle-truncated.pem` says "bad end line"), as rssig does.
- **Unit tests:** `pem_bounds_and_der_trailing_data_are_rejected_without_mutation` and, for a CRL only (feature `retrieval`), `a_refused_body_is_read_per_pem_block` (`engine/src/trust/loading.rs`: a body re-wrapped at 76 columns, at 40 or on one line, RFC 1421 header lines and text before the first block are refused, and 64-column CRLF and bare-CR line endings load), `empty_and_wrong_label_inputs_are_rejected`, `mixed_and_trailing_root_input_is_rejected`, `mixed_and_trailing_crl_input_is_rejected`, `bad_base64_text_around_blocks_and_bytes_after_der_are_refused` and `a_76_column_body_and_whitespace_after_begin_or_in_a_body_are_refused` (`tests/cli/trust_loading.rs`), `each_refused_trust_input_reports_its_code_and_entry` (`engine/tests/trust_loading.rs`: code, entry and an unchanged store for each refused fixture).
- **Note:** The cases pin the wrong label in both directions, a byte after the last block and an unterminated block, and, each for a root and a CRL, a body with one character that is not Base64 (`*-bundle-bad-base64.pem`), text before the first block (`*-bundle-preamble.pem`: read as DER, entry 1) and between two blocks (`*-bundle-between.pem`: entry 2), a newline after a DER object (`root-trailing.der`, `crl-trailing.crl`) and a body wrapped at 76 columns (`*-bundle-76.pem`), whose cases TRUST-T005 moves if it accepts other widths. This index rejects more than OpenSSL and bc-java and is decided without asking (AGENTS.md "Pre-1.0 flow" item 2): it moves no verdict, since rssig already behaves so.

### TRUST-003: A root the path builder cannot read as an anchor is refused when it is loaded

A configured root must decode as an X.509 certificate and read as an anchor to rssig's path builder (`Anchor::read`: PATH-011), so that no verification with the store meets a root it cannot use. One it cannot read is refused with `UnsupportedAnchor` at its entry, even when another root would verify the file. The builder reads a version 3 certificate (unread critical extensions ignored) for its subject, key and name constraints, and a certificate with no version field for its subject and key alone; a certificate with any other version field, such as an explicit version 2 (the case's root, `root-unsupported.der`: `root.der` with only the version changed), decodes but is refused. A root that decodes but breaks the builder's rules is refused the same way: a unique identifier, a signature BIT STRING with unused bits, a version-less certificate with anything after its key, or a content of 65,535 octets or more (PATH-016, PATH-017), and a repeated extension among the six the builder remembers (KeyUsage, SubjectAltName, BasicConstraints, NameConstraints, CRLDistributionPoints, ExtendedKeyUsage; PATH-014) or a value that is not one SEQUENCE for any of them but KeyUsage, whose value it keeps unread so that any value passes (`remember` in `rssig_path/cert.rs`; what is inside the SEQUENCE is not read at load, so a root with a garbage BasicConstraints content loads). One that x509-cert refuses first, such as a length that is not the shortest form, a BOOLEAN that is not canonical or a padded OID, never decodes and is `InvalidEncoding` (PATH-016, PATH-033). Reading an anchor is not verifying it: the root's self-signature, expiry, CA flag, KeyUsage and EKU are not checked here (PATH-011).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1.1 (d): trust anchor information is a name and key, optionally with constraints. What the builder reads from a root is PATH-011's.
  - Written argument: before TRUST-T001 a root that decoded but could not serve as an anchor was silently left out when a search began, so a store could verify less than it held. Refusing it at load puts the failure where the caller can see it.
  - Departure from the references, which accept more: OpenSSL's `X509_STORE_add_cert` (`crypto/x509/x509_lu.c:598` to `605`, `510` to `560`) adds any decoded certificate to the store whatever its version, and bc-java builds a `TrustAnchor` from any certificate it is given (`X509RevocationChecker.java:148`); neither asks whether it can serve as an anchor.
- **Unit tests:** `unsupported_anchor_is_not_silently_excluded`, `a_version_1_root_is_loaded_and_anchors_the_chain` and `roots_the_builder_cannot_read_are_refused_at_load` (`tests/cli/trust_loading.rs`), `each_refused_trust_input_reports_its_code_and_entry` (`engine/tests/trust_loading.rs`: code, entry and an unchanged store for each refused fixture), `every_root_loaded_is_compared_with_webpki` and `system_roots_empty_unsupported_malformed_and_duplicate_results` (`engine/src/trust/loading.rs`); the anchor reading itself, `a_version_1_root_is_read_for_its_name_and_key` and `a_version_1_root_must_end_with_its_signature` (`engine/src/trust/rssig_path/tests.rs`).
- **Note:** The refusal is the whole input's (TRUST-001): `root-bundle-unsupported.pem` is a good root followed by the version 2 one, and the error names entry 2. `root-v1.der`, `root.der` with no version field and no extensions, loads and anchors the chain, reported as version 1. Each of `root-v1-extensions.der` (no version field, its extensions kept after the key), `root-unique-id.der` (an issuerUniqueID) and `root-duplicate-extension.der` (BasicConstraints twice) decodes and is refused as `UnsupportedAnchor` at entry 1. PATH-017 said a configured root that is not version 3 is read for its name and key; that holds for a certificate with no version field only, and its wording now says so.

### TRUST-004: An empty or whitespace-only input is refused

A root or CRL input that is empty, or holds only ASCII whitespace, is refused with `EmptyInput` and no entry position: never a successful empty load. So a bundle that was truncated to nothing, or a file written empty, fails where it is loaded and does not become a store with fewer roots or CRLs than the caller named. A store that was never loaded into is another matter: `TrustStore::default()` is empty on purpose, and a trusted verification against it fails `untrusted_root` at `certificate_chain` (PATH-001).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL refuses a file that yields nothing: `X509_load_cert_file_ex` raises `X509_R_NO_CERTIFICATE_FOUND` when no certificate was read (`by_file.c:126` and `127`), `X509_load_crl_file` `X509_R_NO_CRL_FOUND` (`by_file.c:200` and `201`) and `X509_load_cert_crl_file_ex` `X509_R_NO_CERTIFICATE_OR_CRL_FOUND` (`by_file.c:276` and `277`). bc-java's single-object loaders refuse it too (`engineGenerateCertificate`, `CertificateFactory.java:205` to `207`; `engineGenerateCRL`, `322` to `324`), but its collection loaders return an empty list (`286` to `302`), so the references do not settle it for a bundle.
  - Written argument: a source the caller named that supplies nothing is a mistake to report; loaded silently, a roots file that came out empty would leave the verification running on the other roots alone.
- **Unit tests:** `empty_or_whitespace_input_is_explicitly_rejected` and `each_refused_trust_input_reports_its_code_and_entry` (`engine/tests/trust_loading.rs`), `empty_and_wrong_label_inputs_are_rejected`, `a_whitespace_only_input_is_refused_as_empty` and `empty_store_remains_untrusted` (`tests/cli/trust_loading.rs`).
- **Note:** `trust-empty.pem` is an empty file and `trust-whitespace.pem` holds spaces, a tab, CRLF and LF alone; `decode_input` trims before it tests for empty, so both are refused the same way, for roots and for CRLs. The system store's empty result is TRUST-005.

### TRUST-005: An operating-system root enumeration is taken whole or refused whole

The application enumerates the operating system's roots and hands the engine both what it found and the errors it met (`TrustStore::from_system_roots`); the engine never enumerates. Any enumeration error refuses the whole result, roots it did return included (`NativeEnumeration`, one cause listing every native error once and how many returned roots were discarded). An error-free empty result is refused (`EmptyInput`). Otherwise each root passes the checks an explicit root passes, DER decoding and anchor reading (TRUST-003), and the first that fails refuses the whole result as `InvalidEncoding` or `UnsupportedAnchor` at its one-based position in the enumeration, and exact duplicates are kept once (TRUST-007). No store is returned on failure, so a system store that cannot be read whole never becomes a verification with fewer roots, or with none, and never becomes integrity-only. The operating system supplies roots only; no signature, chain, timestamp or revocation check uses it.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: AGENTS.md ("The OS may supply root certificates only" and "Fail closed"). `rustls-native-certs` returns the roots it read together with the errors it met, and a caller that kept the roots would run on a partial store without knowing which roots are missing.
  - Departure from OpenSSL, which accepts more: `X509_STORE_set_default_paths_ex` (`crypto/x509/x509_d2.c:15` to `43`) loads whatever its lookups find, ignores their failures, clears the error queue and returns 1 whether it found a root or none (it returns 0 only when it cannot add a lookup). bc-java has no equivalent in the sources read: it builds no store from the operating system.
- **Unit tests:** `a_partial_system_enumeration_is_rejected_whole`, `an_enumeration_error_is_listed_by_its_display_once` and `system_roots_empty_unsupported_malformed_and_duplicate_results` (`engine/src/trust/loading.rs`), `native_partial_and_total_failures_retain_diagnostics`, `native_results_go_through_the_engines_anchor_checks` and `system_roots_returns_trust_load_error` (`src/roots.rs`), `a_failing_system_root_enumeration_stops_the_cli` and `a_system_root_listing_is_not_called_without_system_roots` (`tests/cli/trust_loading.rs`).
- **Note:** That the CLI stops on a failing enumeration, exit 2 with nothing on stdout, and does not fall back to fewer roots or to integrity-only is pinned by `a_failing_system_root_enumeration_stops_the_cli`, which injects the listing (roots and errors) through `rssig::cli::Host::with_system_roots`; the CLI hands an injected listing and the built-in one to `TrustStore::from_system_roots` at one call site, and the test also pins an empty listing and one whose second root does not load. No case pins this entry, and none can: every case runs with `--no-system-roots` so that it does not depend on the machine's store, and the enumeration is injected in the tests above.

## Tier 2: availability

### TRUST-006: A PEM input of several blocks loads, with ASCII whitespace around its blocks

A PEM input of one or more complete blocks (TRUST-002) loads every block: a bundle of roots for `--roots`, a bundle of CRLs for `--crl`. ASCII whitespace (spaces, tabs, blank lines, `\r\n`) before the first block, between blocks and after the last is allowed and ignored, on lines of its own and also on a marker's line before a `-----BEGIN` marker (an indented one) and after an `-----END` marker. Whitespace after a `-----BEGIN` marker and whitespace on a Base64 line of the body, leading or trailing, are refused (`InvalidEncoding`), as is an indented `-----END` marker or a blank line inside a body. The result is that of loading each object as DER: the same verdict and the same report, with the CRL `role` `supplied` (a loaded CRL is not reported as verified) and no `signature_verified`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL loads every certificate of a PEM file (`by_file.c:117` to `152`, the loop adds each block) and every CRL (`192` to `216`), and `PEM_read_bio` skips blank lines before a header (`pem_lib.c:798`).
  - bc-java reads every certificate of the stream (`CertificateFactory.java:286` to `302`) and `PEMUtil.readLine` skips empty lines (`PEMUtil.java:48` to `60`).
  - The two agree that a multi-block PEM file loads and that blank lines around its blocks are no fault, so a bundle of blank-line-separated blocks is safe; but rssig differs from them on a marker's own line. It accepts whitespace before a `-----BEGIN` marker, which neither reference does (OpenSSL's `get_name` needs the line to start with `-----BEGIN`, `pem_lib.c:798` to `801`; bc-java's `getBoundaries` uses `startsWith`, `PEMUtil.java:28` to `31`), and it refuses whitespace after a `-----BEGIN` marker and on a Base64 body line, which both read (OpenSSL strips trailing whitespace of every marker line, `sanitize_line` under `PEM_FLAG_EAY_COMPATIBLE`, `pem_lib.c:733` to `737`, `1034`; bc-java ignores what follows a marker, `startsWith`; a leading or trailing space on a body line is read by `openssl x509` 3.0.13, run, and by bc-java's `Base64.decode`, which skips whitespace, read and not run). Both references refuse an indented `-----END` marker, as rssig does (OpenSSL needs the END line to start with `-----END`, `pem_lib.c:870` and `894`, run: `openssl crl2pkcs7` 3.0.13 says "bad end line"; bc-java, read and not run, does not take it for a boundary, `PEMUtil.java:28` to `36`, and appends it to the body, `158`, which then ends in "no footer found" or a header/footer mismatch, `151` to `165`). So the rule as a whole is Observed and the references' agreement does not settle it. TRUST-T005 decides both.
- **Unit tests:** `valid_pem_and_duplicates_preserve_exact_reports` (`tests/cli/trust_loading.rs`: the bundles' output equals the DER run's), `a_76_column_body_and_whitespace_after_begin_or_in_a_body_are_refused` and `whitespace_before_a_begin_marker_loads_the_block` and `a_space_after_an_end_marker_loads_the_block` (`tests/cli/trust_loading.rs`), `repeated_der_and_pem_loads_preserve_reports_and_original_bytes` and `each_refused_trust_input_reports_its_code_and_entry` (`engine/tests/trust_loading.rs`).
- **Note:** The cases are `root-bundle-good.pem` with `crl-bundle-good.pem` (the PEM encodings of the single-object fixtures) and `root-bundle-whitespace.pem`, a root block with whole whitespace lines (spaces, tabs, newlines) around it. A stored certificate or CRL keeps the exact DER supplied or decoded, never a re-encoding. On a marker's line and in a body, the cases pin the rule as it stands until TRUST-T005 decides it: `root-bundle-indented.pem` (`path-other-root.der`, then `root.der` with a space and a tab before its `-----BEGIN` marker) loads, and its indented block anchors the chain (`path-001-other-root-alone-leaves-the-chain-untrusted`: `path-other-root.der` alone leaves it untrusted, PATH-001), `root-bundle-end-space.pem` and `crl-bundle-end-space.pem` (a space after the first block's `-----END` marker, then a block that alone leaves the chain untrusted or the revocation unknown: `path-001-other-root-alone-leaves-the-chain-untrusted`, `crl-001-another-issuers-crl-alone-leaves-revocation-unknown`) load, and the spaced block decides the result, and for a root and a CRL `*-bundle-begin-space.pem` (a space after the `-----BEGIN` marker), `*-bundle-body-leading-space.pem` and `*-bundle-body-trailing-space.pem` (a space before or after the first Base64 line) are refused at entry 1.

### TRUST-007: An exact duplicate is loaded once, and a distinct certificate of the same key is kept

An artifact whose DER is byte for byte one already loaded is not loaded again, whether it repeats within a bundle or comes in another call, and the first occurrence's order is kept. So a verification that names the same root or CRL twice reports one CRL, not two, and a repeat counts toward no artifact limit, by the code and [host limits](host-limits.md) (the source bytes still count). Two certificates with the same subject and key but different DER, such as roots with different name constraints or a cross-signed pair, are different anchors and both stay (PATH-010, PATH-012); the loader neither merges them nor chooses between competing CRLs.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL follows for an exact match: `x509_store_add_obj` (`crypto/x509/x509_lu.c:538` to `553`) does not add an object that `X509_OBJECT_retrieve_match` finds (equal by `X509_cmp`) and still returns success.
  - bc-java's collection loaders hold every certificate read, duplicates included (`CertificateFactory.java:293` to `299`), and leave deduplication to the caller.
  - Written argument: a repeat adds no information and must not inflate a result's report or a limit; comparing the whole DER means two certificates that differ only in a constraint are never confused.
- **Unit tests:** `exact_duplicates_are_idempotent_but_distinct_anchors_remain` (`engine/src/trust/loading.rs`), `repeated_der_and_pem_loads_preserve_reports_and_original_bytes` (`engine/tests/trust_loading.rs`: a repeat leaves the root and CRL counts and the DER bytes held as they were), `valid_pem_and_duplicates_preserve_exact_reports`, `repeats_spend_none_of_the_loaded_store_limits` and `repeats_still_spend_the_bytes_read` (`tests/cli/trust_loading.rs`), `the_repeat_case_reads_past_the_loaded_store_limits` (`src/cli/limits.rs`: the case reads more than the CLI's limits themselves).
- **Note:** `trust-007-duplicates` loads two identical root blocks and two identical CRL blocks. `trust-007-repeats-over-limits` reads 4158 roots (63 files of 66 copies of `root.der`) and 65 copies of `good.crl`, past the CLI's 4096 roots and 64 CRLs, and verifies as with one of each. Its 32 MiB of retained DER cannot be reached by repeats in root or CRL files, whose bytes a repeat still spends from the CLI's 32 MiB read budget first (`repeats_still_spend_the_bytes_read`: a fifth read of one 8 MiB file finds no budget); a system-root listing is not charged to that budget, and a repeat in it is kept once too (TRUST-005, `system_roots_empty_unsupported_malformed_and_duplicate_results`); a listing of distinct roots meets it (LIMIT-006, `a_store_over_32_mib_of_der_is_refused`). The engine test pins that repeats leave the bytes held as they were. The artifact limits themselves are `LIMIT-`.

## Tier 3: result diagnostics

### TRUST-008: A failed load is a configuration error, not a verification result

A root or CRL that does not load stops the command before any file is verified: exit 2, nothing on stdout, and one plain `error:` line on stderr that names the source file (a system-root failure has none) and, where one applies, the failing entry's one-based position (`entry 2`) and cause, each cause printed once. The words around the file name and the position are prose, not a contract. It does not emit a partial verification report. It holds for a file that is malformed, one that is missing and one that cannot be read, and for a root or CRL equally. The library reports a `TrustLoadError` with a kind (`Roots`, `Crl`, `SystemRoots`), a non-exhaustive code (`EmptyInput`, `InvalidEncoding`, `UnsupportedAnchor`, `NativeEnumeration`) and the entry position where one applies (DER is entry 1, PEM counts blocks, an enumeration its order); a caller matches the kind and code, never the prose.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a configuration mistake is not a finding about a file, so it takes the argument-error path (docs/cli.md), not a per-file JSON verdict that a consumer could read as one; the position and the source let the caller fix the right file.
  - [trust-loading.md](trust-loading.md), "Typed diagnostics and verification evidence"; `engine/src/trust/error.rs` (the codes and their summaries) and `src/cli/verify.rs` (the context each load adds).
- **Unit tests:** `a_root_or_crl_with_a_padded_oid_is_refused`, `unsupported_anchor_is_not_silently_excluded`, `mixed_and_trailing_root_input_is_rejected` and `empty_and_wrong_label_inputs_are_rejected` (`tests/cli/trust_loading.rs`, through its `rejected` helper: exit 2, empty stdout, `error:` first, the file named, the cause printed once), `system_roots_empty_unsupported_malformed_and_duplicate_results` (`engine/src/trust/loading.rs`: kind, code and entry position of a system store).
- **Note:** The four cases are a file that is not a certificate or CRL (`not-pe.bin`) and a file that does not exist, for `--roots` and `--crl`; the other entries' cases pin the entry position and the single cause for what they refuse. Reading a file to verify is `CLI-`: its failure is a per-file `read_failed` result (exit 1), not this error.
