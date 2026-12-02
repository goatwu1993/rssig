# CAB format decisions

**Skeleton.** This index is not numbered yet. It answers one question: **How is a CAB file parsed and hashed for signing?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index).

## Scope

CAB files: reserve area, cabinet hash.

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`, `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.

## Sources

- [cab.md](cab.md)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`. What each key means, and which part of it another index owns, is in [Format indexes](decisions.md#format-indexes).

- `hash`: the cabinet hash must match what was signed (`cab_digest_mismatch`).
- `structure`: a malformed or unsupported cabinet fails closed (`invalid_cab`).
- `support`: supported layouts and signers verify, including signatures from independent producers (jsign, nfedera); timestamp controls are TSA-007.
- `unsigned`: a cabinet without a signature reserve, or with an empty one, is reported as `unsigned` at `cab`. "Without a signature reserve" means no per-cabinet (header) reserve: the RESERVE_PRESENT flag is clear, or it is set with `cbCFHeader` = 0 whatever `cbCFFolder` and `cbCFData` say, so a cabinet that reserves only per-folder or per-datablock space is `unsigned` (as jsign's `mscab/sample3.cab` is on a manual run; it packs Microsoft's MORE.exe and is not committed; CAB-T005 pins a makecab-built equivalent), not `invalid_cab` (CAB-T003). A header reserve that is present (`cbCFHeader` > 0) but is not the supported 20-byte signature header stays `structure` (`invalid_cab`), as do the four reserve-size bytes lying outside `cbCabinet` and data after an unsigned cabinet's `cbCabinet`. As for a cabinet with no reserve, the folder, file and data tables (and the per-folder and per-datablock reserves they carry) are not walked before `unsigned` is reported; walking them first is CAB-T005. Whether a header reserve with empty structures and zero padding (jsign's `mscab/sample4.cab`, made by makecab with `ReservePerCabinetSize=6144`) is `unsigned` is CAB-T004.
- `sip`: the signed content's SIP identity (type, UUID, version, reserved fields) and framing must be this format's; anything else is `malformed_cms`.

**Why `cbCFHeader` = 0 is no signature reserve** (Observed, diagnostics only: both results reject; decided without asking under AGENTS.md "Pre-1.0 flow" item 2, CAB-T003).
Microsoft's [Microsoft Cabinet Format](https://learn.microsoft.com/en-us/previous-versions/bb417343(v=msdn.10)) (learn.microsoft.com, page dated 2013-11-19, updated 2021-12-02; read 2026-12-02; [MS-CAB] itself is listed only as an archived PDF on [[MS-OXPROTLP]: Archive Documents](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprotlp/5641c1b2-35ed-4542-9058-a07ccab5b0a1)) makes such a cabinet well formed and reserves code-signing space in the per-cabinet reserve, not the per-folder one:
"flags.cfhdrRESERVE_PRESENT is set if this cabinet file contains any reserved fields. When this bit is set, the cbCFHeader, cbCFFolder, and cbCFData fields are present in this CFHEADER."
"cbCFHeader ... Indicates the size in bytes of the abReserve field in this CFHEADER. Values for cbCFHeader range from 0 to 60,000."
"abReserve[cbCFHeader] (optional) If flags.cfhdrRESERVE_PRESENT is set and cbCFHeader is non-zero, then this field contains per-cabinet-file application information."
"abReserve[CFHEADER.cbCFFolder] (optional) If CFHEADER.flags.cfhdrRESERVE_PRESENT is set and cbCFFolder is non-zero, then this field contains per-folder application information."
Its FCI section, FCICreate: "The cbReserveCFHeader, cbReserveCFFolder, and cbReserveCFData fields can be set to create per-cabinet, per-folder, and per-datablock reserved sections in the cabinet. For example, setting cbReserveCFHeader to 6144 is commonly used to reserve a 6k space in the cabinet file as needed for codesigning. The other reserved sections are not commonly used."
Its Cabarc User's Guide, "Reserve Space for Code Signature": "Cabarc can reserve space in the cabinet for a code signature. This is done using the –s option ... For code signing, 6144 bytes need to be reserved".
Microsoft does not document the signature header inside that reserve, so for the rest the references decide, and they differ:
[jsign `CFHeader.read`](https://github.com/ebourg/jsign/blob/cf5d2ceaf2ec80cb793f7377749ef811d4be4d34/jsign-core/src/main/java/net/jsign/mscab/CFHeader.java#L158-L173) reads a reserve only when `cbCFHeader > 0` and `hasSignature()` (L289-L291) is false without one, so sample3 is unsigned (and jsign signs it, `MSCabinetSignerTest`, keeping its per-folder reserve beside the new 20-byte header reserve: a layout rssig does not verify yet and reports `invalid_cab`, CAB-T002);
[osslsigncode `cab_ctx_get`](https://github.com/mtrojnar/osslsigncode/blob/04c9aa7e50a6f7d0ccf0bfc1c657aa1054c6c798/cab.c#L638-L652) and [relic `Digest`](https://github.com/sassoftware/relic/blob/02c54d584ca9eaa8f648763cd53bc77c4ff3d19c/lib/cabfile/cabfile.go#L50-L57) refuse it: osslsigncode any reserve sizes but its own 20-byte header ("Additional header size"), relic a header reserve under 20 bytes or any per-folder or per-datablock reserve ("unknown reserved data"; it reads a larger zero-padded header reserve as empty, L61-L78).
The flag with all three sizes zero (`cab-unsigned-zero-reserve-sizes`) is `unsigned` too: Microsoft's "set if this cabinet file contains any reserved fields" says when a writer sets the flag, not that a reader must reject it without one, and its size fields "range from 0"; jsign's reader accepts it and reads no reserve (`CFHeader.read`, above), though its writer clears the flag in that case (`setReserve`, L293-L304).
rssig follows Microsoft and jsign: osslsigncode and relic refuse a layout they cannot sign, not one Microsoft's format calls malformed, and a cabinet with no per-cabinet reserve has nowhere to carry a signature, which is what `unsigned` reports ([problems.md](problems.md#unsigned)).
Guarded by `cab_header_reserve_size_alone_decides_no_signature_reserve` (engine/tests/parse_core.rs).
