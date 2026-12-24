# LIMIT-T058 fix: Bound what the namespaces and attributes of a package's or WSF's XML cost to read

Task detail for **LIMIT-T058** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIMIT-T056, whose bound on what a verification
holds leaves a file's own structure out ([the bound](../verification-budgets.md#what-a-verification-holds-and-takes)).

## The inputs and what they cost

All integrity-only, printed on 2026-12-24 on 267ee17 with LIMIT-T056 in, at a
load average of about 1, by

`(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(h)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)`

from `namespaces`, `namespaces_in_a_wsf` and `attributes` in
`engine/src/tests/held_memory.rs`. Each costs the same under today's counters as
with only `reports` left, but for noise. "Allowed" is 40 times the file, with
its signature and XML parts as they expand, and 24 MiB.

**Namespaces: memory and time.** N of them declared at the root (`xmlns:n0="u"` and so on),
above 99,000 elements `<x xmlns:z="u"/>`, under the parser's 100,000 nodes:

| Input | N | File | Expanded | Holds | Allowed | Time |
|---|---|---|---|---|---|---|
| a package's manifest | 0 | 5 KB | 1,550 KB | 12 MB | 84 MB | 0.02 s |
| | 300 | 6 KB | 1,554 KB | 68 MB | 84 MB | 11 s |
| | 600 | 7 KB | 1,559 KB | **125 MB** | 84 MB | **36 s** |
| a `.wsf` that verifies | 300 | 1,552 KB | | 69 MB | 84 MB | 11 s |
| a `.wsf` whose signature is two octets that do not parse, refused (`malformed_cms`) | 300 | 1,551 KB | | 69 MB | 84 MB | **11 s** |

The second judgement of PR #386 ran a `.wsf` of 600 too: 1,557 KB, 126 MB, 36 s.
Memory grows with N times the elements and time with the square of N times the
elements, so a larger N in a file of a few KB more costs far more.

**Attributes: time only.** One element of N distinct empty attributes in a manifest:

| N | File | Expanded | Holds | Allowed | Time |
|---|---|---|---|---|---|
| 40,000 | 86 KB | 349 KB | 9 MB | 37 MB | 2.3 s |
| 80,000 | 168 KB | 715 KB | 15 MB | 51 MB | 9.1 s |
| 160,000 | 333 KB | 1,497 KB | 28 MB | 82 MB | **40 to 42 s** |

Time grows with the square of N. The review of PR #386, which found this, ran the
parser alone in a release build: 2.4, 13.0 and 48.0 s for the same three
numbers; a debug build took 19.7 s through rssig for 40,000. Its judge ran 25,000 in 0.65 s and
50,000 in 3.5 s, and a manifest of about a million empty attributes in many elements
(6.7 MB), which holds 105 MB of 284 allowed. By that growth the 8 MiB a part may
take allow about 20 minutes; not run.

The rows of 600 namespaces and of a WSF only print. The others assert what is
allowed of memory. No row asserts a time; the change that ends this makes them refusals or
holds them to a bound of both.

## Where the cost is

`roxmltree` 0.21.2 (`Cargo.lock`), `resolve_namespaces`, `src/parse.rs:958-981`:
for an element that declares a namespace, each one in scope at its parent is
compared with those the element has so far (`Namespaces::exists`,
`roxmltree` `src/lib.rs:750-754`, a scan) and pushed to `tree_order`, two octets each.
rssig limits a document to 8 MiB in a package (`XML_LIMIT`) and to 100,000
nodes, and an attribute, one that declares a namespace included, is no node.

`resolve_attributes`, `roxmltree` `src/parse.rs:1014-1020`: each attribute of an element is
compared with every earlier one of the element, to refuse a duplicate.

Every reader that uses the parser:

| Reader | Reached | Known how |
|---|---|---|
| a package's manifest (`identity_inner`, `engine/src/parse/appx.rs`) | after the signed package digest matches | RUN, the tables above |
| a package's manifest again for a bundle (`resource_package_inner`) | for each package of a bundle | READ ONLY |
| the content types (`content_types_inner`) | as the manifest | READ ONLY |
| the bundle manifest (`bundle_identity_inner`) | as the manifest | READ ONLY |
| the block map (`BlockMap::parse`) | as the manifest | READ ONLY |
| a `.wsf` file (`engine/src/parse/wsf_xml.rs`) | while the file is parsed, before a signature is read | RUN: the rows above, and the judge of PR #386; the file whose signature does not parse costs as much, so nobody need sign it. Attributes: READ ONLY |

## What to do

1. Take the WSF reader as the most exposed: its cost needs no signature.
2. Run the READ ONLY rows.
3. Establish what the references do. Microsoft's documents of the package
   formats and of WSF come first: whether they limit a document's namespaces or
   attributes or which may be declared, and what `signtool` and Windows refuse. Then
   osslsigncode, jsign and relic together. Not established here; OpenSSL and
   Bouncy Castle do not apply, as these are Windows formats.
4. Choose the limit and refuse a document over it before the parser reads it,
   or read it without the copies and the scans. State the bound in time and memory before
   it is measured ([docs/testing.md](../testing.md#measured-figures)).
5. State the result in [parser-bounds.md](../parser-bounds.md#what-reading-a-structure-holds)
   and have every row (h) assert.

The fix is not chosen. A limit rejects more than today and reading without the
copies rejects nothing; either is the agent's call (AGENTS.md, "Pre-1.0 flow",
item 2), told to the owner at the merge. LIMIT-T027 waits for this: `decoded_bytes` holds
down today what a bundle's members expand to together, and without it one bundle
multiplies the cost by its members.
