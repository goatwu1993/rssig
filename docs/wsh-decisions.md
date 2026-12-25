# WSH format decisions

This index answers one question: **How is a WSH file parsed and hashed for signing?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index). One entry is numbered; the other rules are still the [candidate rules](#candidate-rules) below, which WSH-T001 numbers.

## Scope

Windows Script Host scripts: comment styles, encodings, blocks, script hash.

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`, `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.

## Sources

- [wsh.md](wsh.md)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics. Until WSH-T001 orders the index, a new entry takes the next free number.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [WSH-001](#wsh-001-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused) | A WSF whose namespaces and attributes cost too much to read is refused | Observed | acceptance |

## Tier 2: availability

### WSH-001: A WSF whose namespaces and attributes cost too much to read is refused

A `.wsf` is read as XML before its signature is. It is refused before that when
reading it would take more XML steps, counted as
[APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)
says, than 1,048,576 and 16 for each octet of its text as UTF-8: `invalid_wsh` at `wsh`, under
either signature policy and with integrity only, whatever its signature holds.
One element may have about 1,550 attributes where no namespace is declared, and
about 900 with the prefix `xml`. A script that opens with
`<?XML version="1.0" standalone="yes" ?>`, in capitals, is read.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft states no limit on the pages read ([quoted](parser-bounds.md#why-16-steps-an-octet)).
    [<?XML?> Element](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/ha27d40x(v=vs.84))
    (updated 2021-10-22, read on 2026-12-24) gives the opening above and says "This declaration must be the first element in the file".
  - jsign cf5d2ce finds the last `</job>` and parses no XML
    (`jsign-core/src/main/java/net/jsign/script/WindowsScript.java:88`).
    osslsigncode 04c9aa7e (`script.c:24-34`) and relic 02c54d58 read no `.wsf`.
  - Written argument: the figures are APPX-015's, as the parser is the same. The cost is
    the more exposed here, since nobody need sign the file:
    on main at f33acaf one of 1.5 MB, whose signature does not parse, took 11 s.
  - The limit has its own entry by the [Boundaries](limit.md#boundaries) of the LIMIT index,
    which gives a format's XML limits to the format.
- **Unit tests:** those of `engine/src/parse/xml.rs`.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`. What each key means, and which part of it another index owns, is in [Format indexes](decisions.md#format-indexes).

- `hash`: the script hash must match what was signed (`script_digest_mismatch`).
- `structure`: a malformed or unsupported script or signature block, including mixed signature styles, fails closed (`invalid_wsh`).
- `support`: supported layouts and signers verify, including signatures from independent producers (jsign, nfedera); timestamp controls are TSA-007.
- `unsigned`: a script without a signature block is reported as `unsigned` at `wsh`.
- `sip`: the signed content's SIP identity (type, UUID, version, reserved fields) and framing must be this format's; anything else is `malformed_cms`.
