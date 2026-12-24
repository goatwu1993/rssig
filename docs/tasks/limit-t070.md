# LIMIT-T070 fix: Refuse an XML document that would make the parser reserve more than it may hold, before the parser reserves it

Task detail for **LIMIT-T070** in [TODO.md](../../TODO.md). Found by the scope check of LIMIT-T058,
whose [bound](../parser-bounds.md#what-reading-xml-costs) is of time and resident memory and leaves this out.

## Task form

```yaml
goal: "A package's XML or a `.wsf` that would make the parser reserve more than a stated bound is refused with a JSON result, before the parser is called."
facts:
  - fact: "`roxmltree` 0.21.2 reserves 72 octets (64-bit) for each `<` and each `=` of the text before it reads"
    source: "`parse` in its `src/parse.rs`"
    reason: "neither the 100,000 nodes nor the count of LIMIT-T058 bounds it"
  - fact: "a `.wsf` whose comment is 64,000,000 of `=` or of `<` aborts under `ulimit -v 4000000`: exit 134 and no JSON"
    source: "the commands below, 2026-12-24, a release build of f33acaf"
    reason: docs/cli.md promises one JSON document
  - fact: "without the `ulimit` that file is `malformed_cms` and little of the reservation becomes resident"
    source: "the same runs; no row of `held_memory_figures` shows it"
    reason: whether it aborts depends on the limits of the process
  - fact: "an XML part of a package, at most 8 MiB, reserves 604 MB; it aborts under `ulimit -v 600000`"
    source: "a run of the parser alone on 8,388,580 of `=`"
    reason: one part is read at a time
  - fact: "0.21.3 caps the reservation by the text's length and the 100,000 nodes; a 64 MiB `.wsf` may still reserve 970 MB"
    source: "its source; 1,000,000 of `=` ask for 14.4 MB, by a run"
    reason: BUILD-T066 does not finish this task
change:
  - "choose what a document may reserve and refuse one over it before the parser is called, in `parse` of `engine/src/parse/xml.rs`; it rejects more, which is the agent's call"
  - "judge the figure against real scripts first: a script with many `=` in its CDATA is an ordinary `.wsf`"
  - "state the result in docs/parser-bounds.md, under what reading a structure holds"
done_when:
  - "the bound is stated before it is measured (docs/testing.md, measured figures)"
  - a test makes the file and shows the JSON document under a limit on what one allocation may ask for; no fixture of 64 MB is committed
ask: []
waits_for: []
```

## The commands

`python3 -c "open('big.wsf','wb').write(b'<job><!--'+b'='*64000000+b'-->\r\n<signature>\r\n** SIG ** MAA=\r\n</signature>\r\n</job>\r\n')"`
makes the file, and
`(ulimit -v 4000000; rssig verify --integrity-only tests/fixtures/good-wsh-sha512.wsf big.wsf)`
prints `memory allocation of 4608000072 bytes failed`, with no JSON document even for the good file named first. Nobody need sign the file: a `.wsf` is read as XML before its signature.
