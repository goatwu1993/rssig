# CAB Authenticode verification

`rssig verify archive.cab` detects CAB files by their `MSCF` magic, independent
of filename. Library callers may use `verify_cab` to require CAB explicitly.
The verifier parses and hashes cabinet bytes in Rust and shares the PE/MSI CMS,
certificate-chain, nested-signature, timestamp, and local-CRL verification engine.
It never extracts, decompresses, or executes cabinet contents.

Library inspection is available in `rssig-engine` without default features
through `parse::Cab`. It exposes borrowed container bytes, signature bytes, and
`authenticode_chunks()` without authenticating them. With `verify` enabled,
`verify_parsed_cab` reuses that parsed layout and applies full
verification. See the [library API](library.md) for structural errors and the distinction
between container parsing and CMS framing checks.

## Supported layout

The initial implementation accepts CAB version 1.3 with one volume, cabinet
index zero, nonempty folder/file tables, and the standard 20-byte cabinet reserve:
empty structure1, a 16-byte structure2 pointing to an appended CMS signature,
and zero unused fields. In a cabinet with this signature reserve, per-folder
and per-data reserves must be empty. Folder data must follow the file table
contiguously, with bounded, complete data blocks.
File ranges must fit their folders' declared uncompressed lengths. Compression
payloads are opaque signed bytes; verifying a signature does not validate their
decompression or the contained applications' signatures. Data checksums are not
recomputed. Reserved cabinet-header fields must be zero.

A cabinet with no per-cabinet reserve (the RESERVE_PRESENT flag clear, or set
with `cbCFHeader` = 0, whatever its per-folder and per-datablock reserve sizes)
has nowhere to hold a signature and is reported as `unsigned`; see the
`unsigned` candidate rule in [cab-decisions.md](cab-decisions.md#candidate-rules).
Before that result its header must pass the same magic, version, flags,
single-volume index and zero reserved header field checks, `cbCabinet` must be
at least 36 (40 when the reserve flag is set, to cover the four reserve-size
bytes at offsets 36 to 39) and no more than the file length, and no data may
follow `cbCabinet`. Its folder, file and data tables are then walked by the
same walk as a signed cabinet's, starting after the 36- or 40-byte header and
counting `cbCFFolder` bytes of per-folder reserve after each folder entry and
`cbCFData` bytes of per-datablock reserve after each data-block header: the
tables must be nonempty, inside `cbCabinet`, contiguous, with complete data
blocks and file ranges inside their folders, exactly as above. A cabinet that
fails the walk is `invalid_cab` with the message a signed cabinet's walk
gives; see the `structure` candidate rule. The per-folder and per-datablock
reserves' contents are not read.

Multipart/split cabinets (including a file whose iFolder is a continuation
marker, 0xFFFD to 0xFFFF, whatever `cFolders` is), empty cabinets, additional reserve data beside a
signature reserve, inline CMS in the header reserve, noncontiguous folder
layouts, and unknown versions or flags are rejected. The signature must start at `cbCabinet` and its declared
length must cover exactly the remaining file. At most seven zero padding bytes
may follow the CMS DER object. Appended unsigned data is rejected.

For this layout, the digest covers the magic, header bytes 8 through 33,
four zero bytes (cabinet index and empty structure1 length), and all bytes from
the folder table at offset 60 through `cbCabinet`. It excludes the header
checksum and signature reserve metadata. The indirect-data type must be
`SPC_CAB_DATA_OBJID` (`1.3.6.1.4.1.311.2.1.25`); PE/MSI signatures cannot be
substituted. SHA-256/384/512 are supported; SHA-1 requires `--allow-sha1`.
CMS signing algorithms and trust checks retain the shared engine's limits.

## JSON contract

Success returns `format: "cab_authenticode"`. Each signature has a
`package_digest` with `algorithm`, `expected`, and `computed`; `image_digest`
and `extended_digest` are omitted, and `page_hashes` is null. Certificate names,
EKUs, key usage, validity, trust chain, timestamp signer, and supplied CRL artifacts
use the existing domain types. Integrity-only and revocation-disabled modes are
explicitly reflected in the existing trust/revocation fields.

Malformed/unsupported CAB containers return `invalid_cab` at stage `cab`;
missing signatures return `unsigned` at stage `cab`. Digest mismatches return
`cab_digest_mismatch` at stage `package_digest`, with a `details.digest` report.
CMS, certificate, timestamp, and revocation errors retain their existing codes.

## Fixtures and provenance

Committed fixtures include a valid synthetic cabinet containing the inert text
`test`, a counterpart with only payload byte 96 changed, malformed container and
CMS cases, SHA-1/256/384/512 digests, nested signatures, and both timestamp forms.
The synthetic fixture builder assembles the digest input independently of the
production hasher. Named Rust tests also verify that tampered-payload fixtures
retain mathematically valid CMS signatures and that the bad CMS-signature fixture
retains a correct cabinet digest. Ordinary tests only read committed artifacts.

Unsigned cabinets with no per-cabinet reserve are pinned in five good shapes:
`unsigned-cab-no-reserve.cab` (no reserve flag),
`unsigned-cab-zero-reserve-sizes.cab` (the flag with every size zero),
`unsigned-cab-folder-reserve.cab` (`cbCFFolder` = 4),
`unsigned-cab-folder-reserve-128.cab` (the reserve sizes
jsign's `mscab/sample3.ddf` asks makecab for, `ReservePerFolderSize=128`, with
one MSZIP block) and `unsigned-cab-data-reserve.cab` (`cbCFData` = 4). The
`bad-cab-unsigned-*.cab` fixtures each break one table field or reserve size of
the no-reserve, folder-reserve-128 or data-reserve one, except
`bad-cab-unsigned-empty.cab` (the no-reserve header alone, with no folders or
files) and `bad-cab-unsigned-unaccounted.cab` (one byte appended inside
`cbCabinet`).
All are built by the synthetic generator: makecab was not run, and
`sample3.cab` itself packs Microsoft's MORE.exe and is not committed; a
makecab-produced cabinet over inert content is CAB-T006.

`cab-independent-jsign.cab` is the synthetic `unsigned.cab` container signed by
jsign 7.6 using the public deterministic RSA-2048 test identity already used for
MSI interoperability fixtures. Its certificate is named `rssig independent MSI
test signer`. It is tested in explicit integrity-only mode; it is not a trusted
publisher fixture. `bad-cab-independent-digest.cab` changes only payload byte 96.
The artifact hashes, provenance, and expected cases are in the fixture manifest.
These checks do not establish general interoperability or Windows policy parity.

To intentionally recreate the independent signature, first regenerate the
synthetic fixtures and export the public test identity:

```sh
cargo test --locked regenerate_cli_fixtures -- --ignored
cargo test --locked export_msi_test_identity -- --ignored
```

Copy `tests/fixtures/unsigned.cab` to `cab-independent-jsign.cab` in a temporary
directory. The exporter writes `key.pem` and `certificate.pem` to
`std::env::temp_dir()/rssig-msi-test-signing`. With a JRE and jsign 7.6, run:

```sh
java -jar jsign-7.6.jar --keyfile key.pem --certfile certificate.pem \
  --alg SHA-256 cab-independent-jsign.cab
```

Review the resulting artifact, replace the committed independent fixture, derive
its bad counterpart by XORing byte 96 with 1, and update the manifest. Neither
Java nor jsign is required by normal builds, verification, or tests. All signing
keys involved are public test material; never use them outside tests.

Implementation references (read-only local clones):

- [jsign CFHeader and MSCabinetFile, revision cf5d2ce](https://github.com/ebourg/jsign/tree/cf5d2ceaf2ec80cb793f7377749ef811d4be4d34/jsign-core/src/main/java/net/jsign/mscab)
- [relic cabfile, revision 02c54d5](https://github.com/sassoftware/relic/tree/02c54d584ca9eaa8f648763cd53bc77c4ff3d19c/lib/cabfile)
