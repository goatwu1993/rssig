# CRL-T145 fix: Keep using a CRL whose authorityKeyIdentifier has a field the decoder drops, and pin it

Task detail for **CRL-T145** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by [PATH-T071](path-t071.md).

## Owner decision

2026-12-24, in the coordinating session's selection prompt; the question was
checked before it was shown:

> A CA's signed revocation list notes which key signed it. Should rssig still use the list when that note is badly written? Example: the key's ID stands after the CA's name instead of before it. Today rssig checks the list's signature, then uses it: a signer it names is refused, one it leaves out passes.

The owner chose "Keep using it (Recommended)":

> No verdict changes. Pro: the signature already proves the CA made the list; OpenSSL and one of Bouncy Castle's two checkers use it too. Con: the rule stays uneven. When the key's ID stands last, after the CA's serial number, or the note is unreadable, rssig already refuses the list.

Not chosen: "Refuse the list" and "Let it only revoke". The answer is the
approval to record it in CRL-005 (Decided, pins acceptance) and for nothing
wider.

The pull request that recorded the answer (PR #402) changed no entry, case or
fixture; the task stays, though the answer keeps today's behaviour, because no
case pins that result yet and the note in CRL-005, a Decided entry, belongs with
those cases.

## The work

- [CRL-005](../crl.md#crl-005-a-listing-in-a-current-crl-with-a-malformed-aki-counts-beside-a-usable-crl):
  record the answer.
- Cases and fixtures that a list whose authorityKeyIdentifier has a field the
  decoder drops is used, and that it both clears and revokes: the context tags
  `[1][0][2]`, `[1][0]`, `[0][0]` and `[1][1][2]`.
- Beside them, the forms that stay refused, `invalid_crl` with
  `malformed_authority_key_identifier`: `[1][2][0]`, `[0][1][2][2]` and a value
  that does not decode.
- [CRL-067](../crl.md#crl-067-a-partition-whose-fields-are-out-of-order-or-repeated-is-unusable)
  cites `tasn_dec.c:469-471`; it should also name `:440-453`, where OpenSSL
  mostly refuses such a field, as PATH-013 says.
- Run NIST PKITS and x509-limbo on the change; neither has been run.

## Today

Measured on main `bf5357e` by a subagent of the coordinating session, checking
the question before it was shown. The tags are `[0]`
keyIdentifier, `[1]` authorityCertIssuer and `[2]` authorityCertSerialNumber. The
list is the only one the verification has, and its signature verifies under the
issuer's key.

| Fields of the authorityKeyIdentifier | The list omits the signer | The list names the signer |
| --- | --- | --- |
| `[1][0][2]`; `[1][0]`; `[0][0]`, also with another key in the second; `[1][1][2]` | verifies | `certificate_revoked` |
| `[1][2][0]`; `[0][1][2][2]`; the octets `30 05 80` | `invalid_crl` | `invalid_crl` |

An OpenSSL 3.0.13 run made while the question was prepared is not relied on: what
is said of OpenSSL below is from its source.

Why, read and not run: `engine/src/trust/loaded_crl.rs` decodes the extension with
`extension_value`, which does not check the order of the fields, and der 0.7.10
(`src/asn1/context_specific.rs:91-100`) reads past a field numbered below the one
it looks for. A field left after `[2]` is trailing data, so the value does not
decode, and `engine/src/trust/revocation.rs` then reports the list as malformed.

## The references

Read, not run, by the subagents of the coordinating session that prepared and
checked the question.

TODO.md said that OpenSSL and Bouncy Castle both refuse such a list. That is false
of OpenSSL and of one of Bouncy Castle's two checkers.

- **OpenSSL 3a3f1356 uses such a list:** `crypto/x509/x_crl.c:265-269` leaves the
  key identifier unset and sets a flag no CRL code reads, and
  `crypto/x509/v3_purp.c:1353-1354` passes a list with none.
- **Bouncy Castle e03fee0b is split:** its pkix checker does not read the field of
  a full CRL
  (`pkix/src/main/java/org/bouncycastle/pkix/jcajce/RFC3280CertPathUtilities.java:255-294`),
  and its provider validator throws
  (`prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:379-393`).
