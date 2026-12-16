# PATH-T057 fix: Refuse a name whose BMPString or UTF8String value is no Unicode text, as OpenSSL does (owner decision)

Record of **PATH-T057**, finished in PR #319. Found in PR #277's review
(round 6). Owner decision (PR #319, 2026-12-16): "1 A", refuse such a name
as it is decoded, as OpenSSL does (PATH-040).

OpenSSL 3a3f1356 refuses a name, and with it the certificate or CRL, whose BMPString has an odd length or a surrogate unit or whose UTF8String is not UTF-8 (`crypto/asn1/a_mbstr.c:81-84`, `:99-103`, `:128-131`, `:363-366`; `crypto/x509/x_name.c:195-197`), as PATH-034 refuses a malformed UniversalString. rssig reads such a value as malformed and compares its name by its exact bytes (`engine/src/trust/names.rs`, `key`), so two names of the same such bytes match and a path through them verifies where OpenSSL refuses to read it. It predates PR #277 (the builder matched names by their bytes), and PATH-037 keeps it so: such a name matches only its own bytes. Refusing it rejects more, but CRL-041 and PATH-037 (Decided, acceptance) both say such a value compares by its exact bytes, so changing that rule is ask-first (AGENTS.md "Pre-1.0 flow" item 1); pin it with a path fixture and a CRL fixture of each kind. Since CRL-T127 (PR #293) CRL-041 compares such a name as PATH-037 does, by its whole bytes, and lists these values. Found in PR #277's review (round 6).
