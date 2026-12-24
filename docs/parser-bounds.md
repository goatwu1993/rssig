# Parser bounds audit (LIMIT-T001)

This audit covers local structural arithmetic and allocation bounds on 32-bit and
64-bit targets. It does not establish exhaustive input safety. Aggregate verification work is covered by [LIMIT-T002 budgets](verification-budgets.md).
CLI file reads and retained reports use [LIMIT-T003 host limits](host-limits.md).
Fuzz targets for these parsers are described in [fuzzing](fuzzing.md).

| Boundary | Bounds and evidence |
| --- | --- |
| PE | Header ranges checked before additions; section ends and certificate sizes use checked addition. Maximum e_lfanew fixture and truncated-prefix tests retained. |
| DER/CMS | Length-of-length limited to four bytes; checked header/body addition; bounded child counts, opaque recursion, and signer counts; a certificate's names of at most 1 MiB each and its tbsCertificate of at most 16,384 elements ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)). Added rejection of forbidden end-of-contents tags, with a one-byte NULL-parameter mutation. Unknown valid algorithm parameters still remain opaque. |
| CAB | Folder/file counts are u16; table bounds precede allocation and traversal. Block sizes are bounded by remaining cabinet bytes; unpacked totals use u64. Field readers now avoid offset-plus-width overflow, including direct usize::MAX unit tests. |
| NAVX | Checked header-plus-payload size, minimum wrapper length, exact back-pointer and marker validation. Existing truncation/maximum-size tests retained. |
| MSI/MSP | Strict CFB dependency reader, sector alignment, bounded storage depth/entry counts, stream length bounded by input, checked aggregate stream lengths before reading. Mutation coverage includes CFB v3/v4 and MSP. Dependency internals are not independently proven by this audit. |
| ZIP/AppX | Checked slices and u64-to-usize conversions; central-directory equality and count bounds precede allocation. Per-entry/total byte caps bound decompression buffers; exact stream consumption and CRC checked. Verification holds a bundle and its packages together to the one-ZIP total, by checked addition, before each package is verified, and their expanded signature parts to the 4 MiB of one part (APPX-001). Existing overlap/ZIP64/truncation tests retained. |
| PowerShell/XML | Strict text decoding, even UTF-16 byte counts, ordered marker ranges, bounded signature text before base64 allocation. Whole-file decoding is proportional to caller input; host input caps remain LIMIT-T003. |
| WSH | Input/signature limits, checked marker ordering and UTF-16 position conversion; XML node budget and DTD prohibition. Existing encoding, truncation, and resource-limit cases retained. |
| RDP | Input/property budgets precede signature decoding; wrapper length compared by subtraction after a minimum-header check. Existing scope/encoding and maximum-count cases retained. |
| Format detection | One pass over the input for every text marker in UTF-8, UTF-16LE and UTF-16BE, each start position reading a bounded number of bytes (`MAX_READS_PER_START`), about 7.5 reads per byte at worst measured, before and outside the verification budget; unit tests count the reads and compare the classification with the old per-marker scans on every fixture, and the `detect_markers` fuzz target does so on arbitrary input (LIMIT-T014, [verification budgets](verification-budgets.md#format-detection)). |
| AppX XML | Footprint byte and XML node limits; bounded block sizes and checked accumulation. Existing namespace, identity, block-map, and bundle cases retained. |

## What reading a structure holds

The [bound](verification-budgets.md#what-a-verification-holds-and-takes) on the memory of a verification is of its signatures, certificates and CRLs.
What reading a file's own structure holds is outside it: structure is what the same file holds with one
short certificate and no CRL. Known so far, for integrity-only files
that verify (rows (g) to (i) of `held_memory_figures`, `engine/src/tests/held_memory.rs`):

| Structure | Holds |
| --- | --- |
| MSIX/AppX entries | The largest entry but for the signature and XML parts, as it expands, at most 64 MiB: each is read whole and dropped. |
| MSIX/AppX XML (content types, manifest, block map) | Up to 40 times as it expands, 16 to 19 the most found, but for XML that declares many namespaces, which can hold more. A bundle reads one package at a time. Many namespaces, or many attributes in one element, take time by the square of their number (LIMIT-T058). |
| WSF XML | The same parser, before a signature is read: many namespaces take the same memory and time (LIMIT-T058). |
| MSI/MSP directory | Each entry with its whole path: up to about 88 times the file, and about 1 GB for the 100,000 entries allowed (LIMIT-T059). |
| CAB, NAVX, RDP, PE, PowerShell, WSH text; a package of many entries or with a code-integrity catalog | Not measured (LIMIT-T060). |

## Evidence

`engine/tests/parser_bounds.rs` verifies known-good committed artifacts, then exercises
short header prefixes and zero/maximum DWORD mutations through explicit public
format entry points. Mutated fields may be intentionally unauthenticated, so the
mutation property is absence of panic and serializable typed failures, not blanket
rejection. Specific malformed structures retain exact fixture/spec assertions.
No fixture is executed, installed, or rewritten by these tests.

The CMS regression was observed succeeding before the fix, and the direct CAB
maximum-offset test was observed panicking before the fix. Both now reject their
inputs. The CMS pair preserves all bytes except one algorithm-parameter tag;
this tests structural rejection rather than claiming a cryptographic failure.

Validation runs on the host plus the bare-metal parser compile target. Compilation
on a 32-bit target does not execute the mutation corpus there; 32-bit runtime
coverage remains BUILD-T002. Linux runtime validation is delegated to CI.
