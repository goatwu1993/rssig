# Parser bounds audit (LIMIT-T001)

This audit covers local structural arithmetic and allocation bounds on 32-bit and
64-bit targets. It does not establish exhaustive input safety. What a verification counts and holds is in [its own page](verification-budgets.md).
CLI file reads and retained reports use [LIMIT-T003 host limits](host-limits.md).
Fuzz targets for these parsers are described in [fuzzing](fuzzing.md).

| Boundary | Bounds and evidence |
| --- | --- |
| PE | Header ranges checked before additions; section ends and certificate sizes use checked addition. Maximum e_lfanew fixture and truncated-prefix tests retained. |
| DER/CMS | Length-of-length limited to four bytes; checked header/body addition; bounded child counts, opaque recursion, and signer counts; a certificate's names of at most 1 MiB each and its tbsCertificate of at most 16,384 elements ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)). Added rejection of forbidden end-of-contents tags, with a one-byte NULL-parameter mutation. Unknown valid algorithm parameters still remain opaque. |
| CAB | Folder/file counts are u16; table bounds precede allocation and traversal. Block sizes are bounded by remaining cabinet bytes; unpacked totals use u64. Field readers now avoid offset-plus-width overflow, including direct usize::MAX unit tests. |
| NAVX | Checked header-plus-payload size, minimum wrapper length, exact back-pointer and marker validation. Existing truncation/maximum-size tests retained. |
| MSI/MSP | Strict CFB dependency reader, which opens, checks and lists the file; the streams hashed are read by rssig from the tables it checked. Sector alignment, bounded storage depth/entry counts, stream length bounded by input, checked aggregate stream lengths before reading. Mutation coverage includes CFB v3/v4 and MSP. Dependency internals are not independently proven by this audit. |
| ZIP/AppX | Checked slices and u64-to-usize conversions; central-directory equality and count bounds precede allocation. Per-entry/total byte caps bound decompression buffers, and a cap on a stream's blocks its time ([APPX-018](appx-decisions.md#appx-018-an-entry-of-too-many-deflate-blocks-for-its-size-is-refused)); exact stream consumption and CRC checked. Verification holds a bundle and its packages together to the one-ZIP total, by checked addition, before each package is verified, and their expanded signature parts to the 4 MiB of one part (APPX-014). Existing overlap/ZIP64/truncation tests retained. |
| PowerShell/XML | Strict text decoding, even UTF-16 byte counts, ordered marker ranges, bounded signature text before base64 allocation. Whole-file decoding is proportional to caller input; host input caps remain LIMIT-T003. |
| WSH | Input/signature limits, checked marker ordering and UTF-16 position conversion; XML node budget, a limit on what a WSF's namespaces and attributes cost to read, asked before the parser reads it ([WSH-010](wsh-decisions.md#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)), and one before it on what the parser reserves ([WSH-012](wsh-decisions.md#wsh-012-a-wsf-for-which-the-parser-would-reserve-over-288-mib-is-refused)), and DTD prohibition. Existing encoding, truncation, and resource-limit cases retained. |
| RDP | Input/property budgets precede signature decoding; wrapper length compared by subtraction after a minimum-header check. Existing scope/encoding and maximum-count cases retained. |
| Format detection | One pass over the input for every text marker in UTF-8, UTF-16LE and UTF-16BE, each start position reading a bounded number of bytes (`MAX_READS_PER_START`), about 7.5 reads per byte at worst measured; unit tests count the reads and compare the classification with the old per-marker scans on every fixture, and the `detect_markers` fuzz target does so on arbitrary input (LIMIT-T014, [format detection](verification-budgets.md#format-detection)). |
| AppX XML | Footprint byte and XML node limits, and one on what namespaces and attributes cost to read, asked before the parser reads the part ([APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)), and one before it on what the parser reserves ([APPX-017](appx-decisions.md#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused)); bounded block sizes and checked accumulation. Existing namespace, identity, block-map, and bundle cases retained. |

## What reading a structure holds

The [bound](verification-budgets.md#what-a-verification-holds-and-takes) on the memory of a verification is of its signatures, certificates and CRLs.
What reading a file's own structure holds is outside it: structure is what the same file holds with one
short certificate and no CRL. Known so far, for integrity-only files
that verify (rows (g) to (i) and (n) of `held_memory_figures`, `engine/src/tests/held_memory.rs`):

| Structure | Holds |
| --- | --- |
| MSIX/AppX entries | The largest entry but for the signature and XML parts, as it expands, at most 64 MiB: each is read whole and dropped. |
| MSIX/AppX XML (content types, manifest, bundle manifest, block map) | Up to 40 times as it expands and 24 MiB, whatever namespaces and attributes it has, and each reading takes at most 0.4 s for each MiB and 10 ms in a release build ([the bound](#what-reading-xml-costs)). The most measured of a package with its XML as it expands: 15.9 times in the committed rows of 8 MB (row (g), 16 attributes an element), and 18.7 for one package's XML in the second judgement of LIMIT-T056 (`docs/tasks/limit-t056.md` at commit `019386d`). Short text is held to the 24 MiB more than to the 40 times: 5 MB for 112 KB, of 28 MB allowed ([the figures](#what-reading-xml-costs)). A bundle reads one package at a time; each part is read up to twice ([readings](#what-reading-xml-costs), APPX-T015). |
| WSF XML | The same, read once, before a signature is read. What the parser reserves for each `<` and `=` is not in either bound, as it is mostly never used: it has [its own](#what-the-parser-reserves). |
| MSI/MSP directory | Up to 40 times the file and 24 MiB, and reading and hashing the entries takes at most 1 s and 1 s for each MiB of the file, for each digest algorithm the signatures name, in a release build, a measurement no test pins. The directory is listed in one walk, and no entry is looked up by its path but the two of the signature. The names are [held to few collisions](#names-that-collide). The chains of the streams [are in the time](#following-the-chains-of-an-msi). rssig keeps no entry's path, but `cfb` copies the parent's path for each entry of a left spine, so the limits of 100,000 entries and of 32 storages one in another are what hold the memory. Most measured in the committed rows (row (i), 2026-12-30): 31.2 times the file, for 10,000 streams in one spine, and 4.8 to 7.4 s of 13.2 (four runs on a 4-core container, 2026-12-30), for 99,000 streams of which 2,150 names each pass over the others (row `Passing`). |
| Every other | [Below](#the-other-formats). |

## The other formats

What a file that verifies for its integrity only, with one short certificate, holds and takes:

> **Memory.** At most 24 MiB and, times the octets of the file: 2 for a NAVX file and a security catalog, 3 for a CAB, 5 for a PE,
> 6 for PowerShell, VBScript and JScript text and 20 for RDP. A WSF file, all of it XML, has the 40 times
> [above](#what-reading-a-structure-holds). A package or bundle holds at most 4 times its
> octets, its signature and XML counted as they expand (the file's octets where that is less), with its largest
> entry, a code-integrity catalog too, and 24 MiB. A file verified through a catalog (`--catalog`) holds what the two
> would, each alone, and takes the time of both, the file's for each digest algorithm the members of the catalog name.
>
> **Time.** In a release build, at most 1 s, and 0.05 s for each MiB of the file, a package's counted as its
> entries expand, for each digest algorithm its signatures name; a bundle takes 0.3 ms more for each
> entry of its packages.

The PE of the bound may have as many signatures as LIMIT-003 leaves, each with the hash of every page. XML
filled by namespaces or attributes is held to the 40 times and the time [above](#what-reading-a-structure-holds) instead. Format detection
runs before and [has its own figures](verification-budgets.md#format-detection). No test pins the time.

Each multiple is of the copies the parser makes: a script is decoded, and a Windows Script Host one copied again
without its signature; a WSF's scripts are blanked in one more copy, and the XML parser holds up to four copies of a text that
has a reference or a lone carriage return, as it joins what follows; an RDP file's text is held as decoded, with its line
ends changed, by setting and as signed.
Text of UTF-16 holds more than UTF-8, as a character of two octets there takes three once decoded, and a PowerShell script in
Windows-1252 (PS-010) the most, as one octet can take three.

The decoder builds its tables again for each DEFLATE block of codes, even one that holds nothing: 3 µs for one of fixed codes and up to 9 µs for one
that has every code, each time the entry is inflated, which is up to four times. So an entry has at most 16 blocks and one for each 1,024 octets
it expands to ([APPX-018](appx-decisions.md#appx-018-an-entry-of-too-many-deflate-blocks-for-its-size-is-refused)). The rows of the most blocks are at that limit, of the codes found to cost the most. An entry
of one octet may still have the 16. Nothing counts the entries of a bundle's packages together
([LIMIT-003](limit.md#limit-003-a-verification-examines-at-most-64-signatures-and-timestamps)), so what they take is stated for each entry. A bundle
of 55 packages of 4,096 such entries is as large as one may be; one of 63, as many as the reports leave, needs cheaper codes.

The rows (n) (`engine/src/tests/held_memory/structure.rs`) are the costliest structure found for each, and assert the memory. By

`(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(n)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)`

one run on 2026-12-31 on four cores, MB of 2^20 octets:

| Row | File | Holds | Allowed | Time | Allowed |
|---|---|---|---|---|---|
| a NAVX of 128 MB | 128 MB | 132 MB | 279 MB | 0.20 s | 7.4 s |
| a CAB of 65,535 folders and 65,535 files | 2.2 MB | 6 MB | 30 MB | 0.00 s | 1.1 s |
| a CAB of 14,900,000 data blocks | 128 MB | 132 MB | 407 MB | 0.24 s | 7.4 s |
| a catalog of 22,000,000 members (2027-01-01) | 128 MB | 131 MB | 279 MB | 1.32 s | 7.4 s |
| a PE of 65,535 sections | 2.6 MB | 8 MB | 36 MB | 0.01 s | 1.1 s |
| a PE of 64 signatures of page hashes | 125 MB | 311 MB | 649 MB | 0.50 s | 7.3 s |
| a PowerShell script in UTF-8 | 128 MB | 260 MB | 791 MB | 1.65 s | 7.4 s |
| a PowerShell script of what nearly is a marker | 128 MB | 260 MB | 791 MB | 1.53 s | 7.4 s |
| a PowerShell script of three digest algorithms | 128 MB | 260 MB | 791 MB | 3.97 s | 22.2 s |
| a PowerShell script of two readings and three digest algorithms | 128 MB | 259 MB | 791 MB | 7.76 s | 22.2 s |
| a PowerShell script in Windows-1252 | 128 MB | 515 MB | 791 MB | 3.66 s | 7.4 s |
| a PowerShell script in UTF-16 | 128 MB | 450 MB | 791 MB | 1.53 s | 7.4 s |
| PowerShell XML in UTF-16 | 128 MB | 450 MB | 791 MB | 1.54 s | 7.4 s |
| a JScript in ASCII | 64 MB | 194 MB | 407 MB | 1.10 s | 4.2 s |
| a VBScript in UTF-16 | 64 MB | 259 MB | 407 MB | 1.09 s | 4.2 s |
| a WSF of one script in UTF-16 | 64 MB | 259 MB | 2583 MB | 1.29 s | 4.2 s |
| a WSF of text the XML parser joins in UTF-16 | 64 MB | 643 MB | 2583 MB | 1.77 s | 4.2 s |
| an RDP of one signed setting in ASCII | 16 MB | 147 MB | 343 MB | 0.26 s | 1.8 s |
| an RDP of one signed setting in UTF-16 | 16 MB | 163 MB | 343 MB | 0.24 s | 1.8 s |
| an RDP of 4,093 unsigned settings in UTF-16 | 16 MB | 91 MB | 342 MB | 0.12 s | 1.8 s |
| a package of 4,091 entries of 62 KB | 714 KB | 7 MB | 28 MB | 0.36 s | 13.4 s |
| a package of 4,091 empty entries of names of 1,900 octets | 15 MB | 49 MB | 114 MB | 0.10 s | 1.8 s |
| a package of 2,000 empty entries of 16,300 extra fields | 125 MB | 253 MB | 522 MB | 2.66 s | 7.3 s |
| a package of 250 MB of the most DEFLATE blocks | 18 MB | 72 MB | 147 MB | 4.94 s | 13.5 s |
| a package of 4,091 entries of 1 KB of the most DEFLATE blocks | 4.4 MB | 11 MB | 43 MB | 0.80 s | 1.2 s |
| a bundle of 55 packages of 4,096 entries of the most DEFLATE blocks | 225 MB | 232 MB | 1026 MB | 50.60 s | 79.8 s |
| a bundle of 8 MB manifests of references and the most DEFLATE blocks | 15 MB | 31 MB | 985 MB | 10.19 s | 13.0 s |
| a bundle of 8 MB manifests of carriage returns and the most DEFLATE blocks | 15 MB | 43 MB | 985 MB | 8.88 s | 13.0 s |
| a package of a catalog of 8 MB | 12 KB | 13 MB | 32 MB | 0.02 s | 1.4 s |
| a package of a catalog of 8 MB beside a payload of 60 MB | 90 KB | 64 MB | 84 MB | 0.11 s | 4.4 s |

## Names that collide

`cfb` 0.15.0 fills a map of the names as it opens a file (`Directory::build_name_index`), hashed by FNV-1a with no
key, so whoever makes the file can choose names that all fall in one place: 99,000 took 192 s. osslsigncode
and jsign keep no such map.

So before `cfb` opens a file, rssig hashes each name as it does and counts, for each, the names that a
search for it meets where it starts, of the map's places of 16. More than 64 for each name on average is `invalid_msi`, and so are more than 100,000 entries, before `cfb` fills the map with them. Names that are not chosen
meet at most about 15, as the map is at most seven eighths full (`names_that_are_not_chosen_meet_no_more_than_a_map_that_is_full_makes_them`).
`cfb` grows the map from a small one by doubling; each on the way has half the places of the next, and half the names. The look-ups of `cfb` would each cost as much
again for each storage of a path, so rssig finds the names `cfb` holds equal itself (`a_character_has_the_uppercase_cfb_gives_it`).

The count is of the place where a search starts, not of the full ones it goes on to. So the rows (i) of `held_memory_figures` at the limit are `Colliding`, with the names in as few places side by side as it allows, and `Passing`, where 2,150 names of one place each pass over all the others; one row is over it.
An update of `cfb` can change its hash, which only the rows at the limit show.

## Following the chains of an MSI

`cfb` 0.15.0 follows a stream's chain of sectors to its end, however short the stream is, each time it opens the
chain (`Chain::new`, `MiniChain::new`) but for the regular one it opened last, and strict mode lets streams share one. 40,000 streams of one octet over one chain
of 1,000,000 mini sectors, 9 MB, took 96 s. osslsigncode 62d28e2 follows a chain only as far as the
length it reads (`read_mini_stream`, `msi.c`). rssig reads the signature streams through `cfb`, and those it hashes itself.

So before a stream is read, the chain of each that is not empty is followed once, and a file for which
that takes more steps than it has octets is `invalid_msi`. Only streams that share chains can
pass the limit: strict mode refuses a sector two others point to, so chains that are not shared have at
most one entry of the FAT or the MiniFAT for each step, and an entry takes four octets.
Hashing follows each chain once for each digest algorithm, to its end too, since `cfb` refuses a stream whose chain goes wrong past what it holds (`a_chain_cfb_refuses_is_refused`). A step takes about 0.1 µs where the
chain is in no order, so the limit costs about 0.1 s for each MiB, each time.

The rows (i) `Chained` and `Sectors` of `held_memory_figures` are at the limit and over it.

## What reading XML costs

[APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused) and
[WSH-010](wsh-decisions.md#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)
refuse a document whose namespaces and attributes would take the parser more than 16 steps an octet and 1,048,576,
with the message `XML takes too many namespace and attribute comparisons to read`. The bound:

> Read once in a release build, the XML of a document that the limit accepts
> takes at most 0.4 s for each MiB of its text and 10 ms, and holds at most 40
> times its text and 24 MiB of resident memory, whatever namespaces and
> attributes it has, in each of the five readers: a package's manifest, content
> types, block map and bundle manifest, and a `.wsf`.

It is held by measurement, not by the count alone: a step takes at most about 7 ns in every row below whose names stand in
order, the time of plain text taken off and the rows of open elements aside, whose steps are few and whose time is their nodes', and about 13 where the processor cannot foresee how a comparison ends, as with prefixes, their
namespace names and lengths of local names at random. At 13 ns the steps of a MiB take
218 ms and the plain text of a `.wsf` 35, 253 in all. The time was first stated as 0.25 s, when a step was taken to cost 4 ns, and
that is over it; at 0.4 s a step may take about 21 ns, and the slowest measured take about 60 percent, one sample of 70. A `.wsf` of 64 MiB may take
25.6 s, where before the limit a package of 7 KB took 36. It leaves out what the parser reserves for each `<` and `=`
([below](#what-the-parser-reserves)), more than one reading, a package's other structure ([below](#the-other-formats)) and a debug build.

**Readings** in one verification. Content types, block map and a package's manifest: once for each digest
algorithm of the file's signatures, of which a second ends in `invalid_appx`, so twice at most
(`Digests::validated`, `engine/src/verify/integrity.rs`). A bundle's manifest and each member's: the
same, and once more when it verifies, twice at most. A `.wsf`: once. The bound is of one document. The
XML of a bundle and its members together is within the 256 MiB they may declare
([APPX-008](appx-decisions.md#appx-008-a-package-is-one-plain-zip-whose-records-follow-each-other-and-end-with-the-signature)). If POLICY-T004 lets `any` set the second reading's failure aside,
each of four digest algorithms may bring one, and a manifest one more. APPX-T015 would make it one.

**The figures**, of whole verifications on 2026-12-24 at a load average of 1.0 to 1.4, 2.1 as one of the six runs began, 28 samples of each row of
distinct pairs and 12 of the others, by

`(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(h)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)`

Each row but the ones of open elements holds the most of its filling that the limit reads in that document; "Share" is
its steps of the most allowed, and "Of it" the slowest sample's part of the time allowed. The test asserts the memory; it prints the time and asserts nothing of it.

| At the limit | Read | Text | Share | Holds | Allowed | Time, median (slowest) | Allowed | Of it |
|---|---|---|---|---|---|---|---|---|
| a manifest: namespaces | once | 1,535 KB | 99.0 % | 15 MB | 84 MB | 117 (156) ms | 610 ms | 26 % |
| attributes | once | 8,194 KB | 98.9 % | 94 MB | 344 MB | 359 (481) ms | 3,211 ms | 15 % |
| attributes with the prefix `xml` | once | 8,193 KB | 99.4 % | 64 MB | 344 MB | 439 (505) ms | 3,210 ms | 16 % |
| long namespace names | once | 8,154 KB | 93.9 % | 78 MB | 342 MB | 357 (402) ms | 3,195 ms | 13 % |
| distinct pairs, one to an element | once | 181 KB | 100.0 % | 5 MB | 31 MB | 11 (14) ms | 81 ms | 17 % |
| distinct pairs, 64 to an element | once | 112 KB | 100.0 % | 4 MB | 28 MB | 8 (10) ms | 54 ms | 18 % |
| distinct pairs in 8 MB of text | once | 8,194 KB | 100.0 % | 20 MB | 344 MB | 176 (220) ms | 3,211 ms | 7 % |
| a mixture | once | 8,193 KB | 99.3 % | 69 MB | 344 MB | 412 (579) ms | 3,210 ms | 18 % |
| random prefixes, 60 of them | once | 979 KB | 99.9 % | 5 MB | 62 MB | 72 (78) ms | 392 ms | 20 % |
| random prefixes, 60 of them | once | 8,194 KB | 100.0 % | 12 MB | 344 MB | 564 (707) ms | 3,211 ms | 22 % |
| the same on six of ten, 60 | once | 979 KB | 100.0 % | 5 MB | 62 MB | 49 (59) ms | 392 ms | 15 % |
| the same on six of ten, 60 | once | 8,194 KB | 100.0 % | 13 MB | 344 MB | 472 (669) ms | 3,211 ms | 21 % |
| namespaces, all again on each of ten levels | once | 8,190 KB | 99.7 % | 13 MB | 343 MB | 671 (769) ms | 3,209 ms | 24 % |
| namespaces, a tenth again at random | once | 8,134 KB | 96.4 % | 28 MB | 341 MB | 919 (1,240) ms | 3,187 ms | 39 % |
| 98,000 open elements, not at the limit | once | 2,014 KB | 3.5 % | 15 MB | 102 MB | 51 (80) ms | 797 ms | 10 % |
| content types: namespaces | once | 5,389 KB | 96.2 % | 47 MB | 234 MB | 459 (581) ms | 2,115 ms | 27 % |
| attributes, refused after | once | 8,185 KB | 99.6 % | 94 MB | 343 MB | 432 (540) ms | 3,207 ms | 17 % |
| a block map: namespaces, refused after | once | 1,533 KB | 99.0 % | 19 MB | 83 MB | 152 (196) ms | 609 ms | 32 % |
| attributes, refused after | once | 8,185 KB | 99.6 % | 94 MB | 343 MB | 456 (542) ms | 3,207 ms | 17 % |
| a bundle's manifest: namespaces | twice | 2,208 KB | 95.6 % | 21 MB | 110 MB | 355 (419) ms | 1,745 ms | 24 % |
| attributes, refused after | once | 8,194 KB | 99.6 % | 93 MB | 344 MB | 490 (537) ms | 3,211 ms | 17 % |
| a member's manifest: namespaces | twice | 1,537 KB | 99.0 % | 16 MB | 84 MB | 252 (304) ms | 1,221 ms | 25 % |
| a `.wsf`: namespaces | once | 1,532 KB | 98.9 % | 17 MB | 83 MB | 152 (187) ms | 608 ms | 31 % |
| attributes | once | 8,184 KB | 99.8 % | 101 MB | 343 MB | 737 (930) ms | 3,207 ms | 29 % |
| distinct pairs, one to an element | once | 182 KB | 100.0 % | 5 MB | 31 MB | 12 (14) ms | 81 ms | 17 % |
| distinct pairs, 64 to an element | once | 112 KB | 100.0 % | 4 MB | 28 MB | 8 (9) ms | 54 ms | 18 % |
| distinct pairs in 8 MB of text | once | 8,184 KB | 100.0 % | 41 MB | 343 MB | 393 (458) ms | 3,207 ms | 14 % |
| random prefixes, 60 of them | once | 977 KB | 100.0 % | 7 MB | 62 MB | 159 (194) ms | 392 ms | 50 % |
| random prefixes, 60 of them | once | 8,184 KB | 100.0 % | 36 MB | 343 MB | 1,390 (2,230) ms | 3,207 ms | 70 % |
| the same on six of ten, 60 | once | 977 KB | 100.0 % | 7 MB | 62 MB | 156 (184) ms | 392 ms | 47 % |
| the same on six of ten, 60 | once | 8,184 KB | 100.0 % | 36 MB | 343 MB | 1,460 (1,660) ms | 3,207 ms | 52 % |
| namespaces, all again on each of ten levels | once | 8,183 KB | 99.9 % | 27 MB | 343 MB | 673 (917) ms | 3,206 ms | 29 % |
| namespaces, a tenth again at random | once | 8,184 KB | 98.9 % | 35 MB | 343 MB | 1,070 (1,300) ms | 3,207 ms | 41 % |
| 98,000 open elements, not at the limit | once | 2,011 KB | 2.6 % | 16 MB | 102 MB | 60 (98) ms | 796 ms | 12 % |
| random prefixes, 2,000 of them | once | 64,454 KB | 100.0 % | 258 MB | 2,541 MB | 11,785 (15,580) ms | 25,187 ms | 62 % |
| the same on six of ten, 60 | once | 64,454 KB | 100.0 % | 259 MB | 2,541 MB | 11,545 (14,670) ms | 25,187 ms | 58 % |

The same with that XML plain: a manifest of 8,194 KB 44 ms, a `.wsf` of 8,184 KB 226 ms. The random
prefixes are the slowest shapes found, and a tenth of the namespaces declared again at random the slowest of those that declare
again. The count's own time is in each row: elements inside each other are what it holds the most of, and one tag
of 100,000 namespaces, which it does not read to its end, takes a `.wsf` at most 7 ms to be refused. A document over the limit is read as far as where it goes over. A manifest takes under half the time of a `.wsf` for random prefixes, because its root has to
declare a namespace of 63 octets to verify, which counts four steps for each pair, not two; one that declares none is refused, but
after it is read, and costs what the `.wsf` does.

### The count

A step is one comparison of two names, and one more for each 32 octets that the
longest names in play may make it read; or the move of 16 entries of the
parser's sorted list, of two octets each, as 32 octets read and 32 written are what
a comparison of 32 octets reads. A start tag with `n` namespaces in scope,
its own among them, `a` attributes that
declare none, `q` of them with a prefix, the longest prefix in scope of `P`
octets, the longest namespace name of `V` and the longest local name of its
attributes of `L`, all as written, takes

- `a(a - 1)/2 × (1 + (V + L)/32) + q(q - 1)/2` steps to compare its attributes, where `V` is
  at least 36, the length of the namespace no text declares, when one has the prefix `xml`:
  of two with a prefix the parser compares the names of their namespaces and,
  if those are equal, their local names too;
- `(1 + q) × n × (1 + P/32)` to look up the prefixes of the element and its
  attributes;
- if it declares a namespace, `((n + x)(n + x + 1)/2 + s × d + (m - D) × n) × (1 + P/32)` to compare and
  copy those in scope, as below;
- for each namespace it declares, with a prefix of `p` octets and a name of `v`,
  `(2 + log2 k) × (2 + (p + v)/32)` to find it among the `k` distinct pairs
  of prefix and name declared before it in the document, that of `xml` among them, a
  comparison of prefixes and one of names for each it looks at,
  and, if it is new, `k/16` rounded up to put it in its place.

The parser has one namespace in scope for each prefix, the innermost, with two
exceptions the count keeps: it keeps each `xmlns` that one tag repeats, for that element and those below it
that declare nothing, and does not keep `xmlns:xml`. So for a tag that declares `d` namespaces, a
repeated `xmlns` each time, and `x` times that of `xml`, `n = d + (D - s)`: `D` is how many
prefixes are in scope outside it, of `m` namespaces, and `s` how many of those it declares again, each of
which the parser looks for among the `d`. A tag that declares none has its parent's `m`.

Divisions and the logarithm round down. How each term follows from the parser's source is in the
documentation of `engine/src/parse/xml.rs`.

An attribute declares a namespace when its prefix or its local name is `xmlns`.
The first term takes `V` for attributes without a prefix too, where the parser
compares no namespace, so that the count needs no rule for which pairs do: in a
manifest that declares the Windows 10 namespace it is three times the parser's
work. One element there may have about 875 attributes. The lengths count because the
parser compares names whole: two namespace names of 2 MB that differ at the end, on 99,000
elements of two attributes, took it 15.6 s. The 44 namespaces
Microsoft lists for a manifest may all be in scope, above 99,990 elements that
each declare one of them again. A short document may declare some 10,800 distinct
pairs, one to an element.

### Why 16 steps an octet

The figures are rssig's own. The other fixtures use under 2 percent of 16 steps an octet.
Microsoft's 44 namespaces, below a root that declares them, use 7 percent of it when all are declared again on
each of ten, seventeen, twenty or 2,300 levels, 90 when the shortest is declared again on each of five levels, many times over,
and 94 when it is on each of 99,990 elements that hold nothing else; all are read. Under a new prefix of one letter those
elements are just over the limit, at 7.1 MB
(`forty_four_namespaces_are_within_the_limit`). A figure of 8 would refuse the last two once they are large. A larger figure
costs time in proportion, and at 16 the slowest measured take about 60 percent of the bound, one sample of 70. The 1,048,576 steps, at most
about 14 ms, leave a small document room.

What Microsoft says, all read on 2026-12-24, beside the 44 namespaces of
[What's different in Windows 10](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/what-s-changed-in-windows-10)
(updated 2026-05-15), which says "include the namespaces and `IgnorableNamespaces` within the `Package` element":

- [Package](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-f-package)
  (updated 2026-06-17) lets `IgnorableNamespaces` be "An optional string between 1 and 32767 characters in
  length", so the schema has room for more prefixes than the limit reads above many elements that declare one.
- [BlockMap](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-blockmap)
  (updated 2021-05-14) gives its root one attribute.
- [XmlLite Security](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ms752816(v=vs.85))
  (updated 2021-10-26), on a parser of Windows, limits depth and says "Excessively long names can
  constitute a denial of service attack"; that Windows reads packages with it is not established.
- For a `.wsf`, [Using Windows Script Files (.wsf)](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/15x4407c(v=vs.84))
  (updated 2021-10-22) calls the file "a text document containing Extensible Markup Language (XML) code", and
  [<job> Element](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/aky1xc03(v=vs.84))
  (updated 2021-10-22) gives a job one attribute, `id`.
- ECMA-376 Part 2 and [MS-OE376] were not read, nor was Windows run (LIMIT-T034).

Of the other implementations, osslsigncode 04c9aa7e searches the block map for its hash method alone
(`appx.c:1277-1290`), jsign cf5d2ce looks for Publisher in at most 10 MB
(`jsign-core/src/main/java/net/jsign/appx/APPXFile.java:199-202`), and relic 02c54d58 reads each part with Go's
`encoding/xml`, and the manifests with `etree` 1.4.1 too (`lib/signappx/manifest.go:51-67`, `bundle.go:59` and
`:115-119`, `contenttypes.go:74`, `blockmap.go:80`).

## What the parser reserves

[APPX-017](appx-decisions.md#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused)
and [WSH-012](wsh-decisions.md#wsh-012-a-wsf-for-which-the-parser-would-reserve-over-288-mib-is-refused)
refuse a document of more than 4,194,304 `<` and `=` together, with the message `XML has too many < and = characters to read`.
The bound, where a pointer has 64 bits:

> Before it reads, the parser reserves at most 288 MiB for its lists of nodes and
> attributes, 72 octets for each `<` and `=`. While it reads, the two take at most
> 302 MiB of address space.

The list of attributes never grows, as each has its `=`. That of nodes may, once, to at most twice the
100,000 nodes, as a text is a node without a `<` of its own: (4,194,304 + 2 × 99,999) × 72 octets, if the old
list stands beside the new. Once it has read, the parser shrinks both lists: in place with glibc, where this was measured,
while an allocator that copies to shrink may hold what is used of each twice for that time. `what_the_parser_reserves_is_bounded` (`engine/src/parse/xml.rs`) measures documents at the limit.

**Why one number, not a share of the text.** In a large document attributes are the densest markup, as the 100,000 nodes bound its elements.
One may take 5 octets (` a=""`), so a share that never refused them would be at least 14.4 octets for each octet of text, 966 MB for a `.wsf` of 64 MiB. A document under 4 MiB is never refused. One of
64 MiB may hold one of the two characters in 16 octets. The densest script found of over 4 MiB, on 2026-12-25, has one in 41, by
`tr -cd '<=' < <file> | wc -c` on files of npm packages:

| Script | Octets | `<` and `=` | One in |
|---|---|---|---|
| `@anthropic-ai/claude-code` 2.1.42, `cli.js`, minified | 11,495,956 | 281,562 | 41 |
| `typescript` 6.0.3, `lib/typescript.js` | 9,144,216 | 84,407 | 108 |
| `pnpm` 10.28.0, `dist/pnpm.cjs` | 7,548,054 | 102,942 | 73 |
| `yarn` 1.22.22, `lib/cli.js` | 5,320,747 | 61,329 | 87 |
| `pdfjs-dist` 5.4.530, `wasm/openjpeg_nowasm_fallback.js`, the densest of 100 KB or more | 451,777 | 32,411 | 14 |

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
