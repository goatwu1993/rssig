# LIMIT-T062 fix: Write long text an error quotes from a file by its length and SHA-256

Task detail for **LIMIT-T062** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIMIT-T053, whose bound on what a failure holds
leaves these members out ([verification-budgets.md](../verification-budgets.md#what-a-verification-whose-signatures-fail-holds)).

## What an error quotes from the file

Each member below holds text or octets of the file at any length up to what the last column says.
"Held" is in times the quoted octets: by one failure set aside under `--signatures any`, then by a file's own
failure, which holds two (its error and its outcome). Measured on 2026-12-24 at 300,000 octets unless the row says less,
on a prototype of LIMIT-T053 whose code for them is main's.

| Member | Held | Peak | What bounds it today |
| --- | --- | --- | --- |
| `expected` of `content_digest_mismatch` (messageDigest) | 2.0, 4.0 | 4.0 to 6.0 | the file's length |
| `expected` of `timestamp_imprint_mismatch` | 2.0, 4.0 | 4.0 | the file's length |
| `digest.expected` of a PE; by reading, of an MSI, CAB, NAVX, PowerShell and WSH file, through the same `indirect_digest` | 2.0, 4.0 | 4.0 to 6.0 | the file's length |
| `page_hashes.expected` | 2.0, 4.0 | 4.0 to 6.0 | the file's length |
| `page_hashes.computed` | by reading 2 and 4 of 36 octets for each page of 4 KiB | | the PE's pages |
| `tsa_name` | 2.0, 4.0 | 4.0 | the file's length |
| `signature_algorithm.hex` and `public_key_algorithm.hex` (30,000 octets of parameters, the first run and the second read) | 2.0, 4.0 | 15.0 with the certificate | the 65,534 octets of a path's certificate |
| `oid` and `oid_value_hex` of `unsupported_algorithm` | 6.0, 12.0 | 15.0 to 18.0 | the file's length |
| `scope` of `unsupported_rdp_scope` | the file's own alone: 1.0 | 5.0 | the file's length |
| `publisher` (8,192 characters, 32 KB) | the file's own: 2.2 | 4.6 | 8,192 characters |
| `file` of `block_hash_mismatch` (a name of 60,000 octets) | the file's own: 2.1 | 5.2 | 65,535 octets, the ZIP's name field |
| `file_name` and `bundle_package` | by reading, as `file` | | the same |
| text quoted in a message, its copy in `detail` and the cause: a repeated RDP setting's name (`engine/src/parse/rdp.rs`), an XML attribute's (`engine/src/parse/appx.rs`), a ZIP entry's (`engine/src/parse/appx/zip.rs`) | by reading, not run | | no limit of its own seen for the first two; 65,535 octets for the third |

Bounded already, and not in the list: an MSIX's `digest.expected` (four or five digests long, or `malformed_cms`), an MSI's
`extended_digest` (at most 64 octets), a block's digests, and `fractional_seconds`.

## What to do

- Write each value over a length of its own by `length` and `sha256`, as CRL-065 does with a CRL's issuer and PATH-026 with a CA's purpose, in
  `details`, in the message and in the cause. A digest of the length its algorithm has is always written in full: it is what a reader compares.
  Run the rows marked as read first.
- Settle it with step 4 of the redesigned result ([limit-t043.md](limit-t043.md#order-of-work)) or before it: both change the same errors.
- **What is accepted.** Shorter errors can let a file pass LIMIT-007 that a set-aside failure's size refuses, the effect the owner approved for
  the redesign (2026-12-23, [rssig accepts more in one way](limit-t043.md#rssig-accepts-more-in-one-way)).
- `limit-007-failure-over-the-reserve` depends on a `tsa_name` of 36 KB: give it another input, so that a failure over the 64 KiB stays pinned.
- State the bound before the figures are run ([Measured figures](../testing.md#measured-figures)); the rows "a messageDigest of 10 MB" of
  `held_memory_figures` are LIMIT-T053's and measure the first member.
