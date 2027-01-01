# CAT-T004 feat: Verify a file through the catalog `--catalog` names

Task detail for **CAT-T004**. The owner's answers, the hash of each kind of file and the sources:
[cat-decisions.md](../cat-decisions.md).

## Task form

```yaml
goal: "`verify --catalog <CAT> <FILES>...` verifies each file the trusted catalog lists, and refuses each it does not."
facts:
  - fact: a file without a signature is `unsigned`
    source: "the `unsigned` entry of each format index"
    reason: it stays so without the option
  - fact: with the option the catalog alone decides, so a file whose own signature is broken or revoked verifies
    source: owner, PR #579
    reason: it is newly accepted, and only so
  - fact: no reference carries a catalog of Microsoft with SHA-256, nor a file that its `hyperv.cat` lists
    source: docs/cat-decisions.md, What a member holds
    reason: BUILD-T078 asks for a real one, which must be fetched
change:
  - the option, and its counterpart in the library
  - "the comparison of each format's hash with the members', as docs/cat-decisions.md, What a member holds, says"
  - "the result: that the signature is the catalog's, and which catalog by its SHA-256"
  - "the `CAT` entries of membership; docs/boundaries.md, docs/cli.md, docs/library.md, docs/problems.md, docs/comparison.md, README.md and the output schema"
  - "the fuzz target that reaches the library's function, and its line in `fuzz/entry-points.txt`"
done_when:
  - "a listed PE, CAB, MSI and script verify, and a changed one, an unlisted one and an unlisted one with a good signature of its own are refused, each with a case"
  - "a listed file is refused when the catalog has a broken signature, an untrusted signer or a revoked signer, each with a case"
  - "under `--signatures any`, a file that only a failing signature's list holds is refused, with a case of a nested signature"
  - a listed file with a broken signature of its own verifies, with a case
  - "a listed PE with no certificate table, its size no multiple of 8, verifies, with a case"
  - a listed CAB with no signature reserve verifies, with a case
  - "a listed PE is refused when its certificate table has a second entry, a payload that is no DER object, or a byte other than zero after it, each with a case"
  - a listed CAB with a byte other than zero after its signature is refused, with a case
  - a listed RDP, NAVX, MSIX and catalog file verify by the hash of the whole file, each with a case
  - "under `--signatures all`, a file that only a nested signature's list holds verifies when every signature does, and is refused when one fails, each with a case"
  - a SHA-1 match is refused without `--allow-sha1`, with a case
  - a PE member whose page hashes do not match is refused, with a case
  - "a listed file of no supported format stays `unsupported_format`, with a case"
  - a real catalog of Microsoft and a file it lists verify, by a command docs/release.md can repeat
ask: []
waits_for: [CAT-T003]
```
