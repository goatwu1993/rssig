# PATH-T058 fix: Decide self-issued from the names as the file writes them

Record of **PATH-T058**, finished in PR #319 as unreachable: PATH-040
(PATH-T057) refuses a name holding a value that is no Unicode text, so every
name of a certificate that decodes compares by its prepared form (its values
as text where CRL-041 reads text, by their exact bytes otherwise), never by
its whole bytes, and the re-encoded
names policy processing compares give the verdict the file's names give.
`every_certificate_name_compares_alike_as_written_and_re_encoded`
(`engine/src/tests/issuer_names.rs`) fails if a decoded certificate's name
ever compares otherwise as written and re-encoded, and if a certificate of the
shape below is read again (it asserts the refusal itself). Found in PR #277's post-merge review (code-review skill, high effort).

`policy_cert` (`engine/src/trust.rs`) decides whether a certificate is
self-issued for policy processing (RFC 5280 section 6.1.4 (h) to (j); PATH-027)
by comparing its subject and issuer re-encoded (`universal_string::name_der`,
which sorts a SET OF) with `CanonicalName`. The path builder compares the
names as the file writes them (PATH-037). The two agree except for a name
that `CanonicalName` compares by its bytes, one holding a BMPString or
UTF8String value that is no Unicode text: with its subject and issuer written
with a SET OF in different orders (so their bytes differ, at least one out of
DER order), they are two names to the builder and one to policy processing, which then spares the certificate the explicit_policy,
policy_mapping and inhibit_anyPolicy decrements and may let anyPolicy through.
OpenSSL refuses such a name outright (PATH-T057). It predates PR #277, which
kept the re-encoded comparison.

Fix: compare the names as the file holds them (the tbsCertificate's raw
issuer and subject), as the search does (`Search::same_name` then; `Names::class` since LIMIT-T036), so a certificate is
self-issued exactly when the builder takes its issuer and subject as one name.
That rejects more, so it is the agent's call (AGENTS.md "Pre-1.0 flow" item 2);
pin it with a policy fixture of that shape whose verdict the exemption decides. PATH-T057's
answer may make the case unreachable, which does not remove the need to
compare as the builder does. It did, and with it the need went: PATH-040 (PATH-T057) refuses such a name, so
every name of a decoded certificate compares by its prepared form, never by
its whole bytes, and the case is
unreachable. Comparing the names as the file holds them would then change no
verdict, so the fix above was not made;
`every_certificate_name_compares_alike_as_written_and_re_encoded` fails if
the re-encoded and the written names ever compare differently again.
