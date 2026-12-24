# PATH-T077 fix: Say, and ask the owner about, what PATH-023 and PATH-039 newly accept other than at a work limit

Task detail for **PATH-T077** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## What the owner was asked

Both entries ([path.md](../path.md)) say that a path their rule refuses does
not stop the search. Each question named only the effect at a work limit:

- PATH-023, 2026-12-15 (PR #275, "1 A"): "may rssig accept a file it used to
  reject only because the search hit the name-comparison limit?"
- PATH-039, 2026-12-16 (PR #298, "1 A"): "may a path that fails PATH-039 leave
  the search's shared policy-step count unspent, so that a later, valid path
  can verify where main had already spent the count on it?"

PR #298's description says: "The one way a file main rejects can now verify is
the owner's answer below." By the probe below, that is incomplete.

## What a probe found

On 2026-12-24 a subagent of the coordinating session, checking another
question, probed main `00ba925`. It put a cross-certificate first and had a
valid second path present. The cross-certificate either lacked a
subjectKeyIdentifier (PATH-039) or carried an empty nameConstraints
(PATH-023). With the rule, the file verified. With the rule off, it failed:
with `ambiguous_issuer_keys` in one arrangement, and on a root whose extension
does not decode in another. The probe was deleted and is not committed, and
nobody has reproduced it.

Neither entry states this effect. PATH-013 states it for its own rule
("Refusing an intermediate for its fields can accept more"), and its cases
`path-013-good-rollover-beside-a-misordered-cross-certificate` and
`path-013-good-second-root-beside-a-misordered-cross-certificate` can serve as
a model.

## The work

1. Rebuild the probe as committed cases, and measure.
2. State the effect in PATH-023 and PATH-039.
3. Put the question to the owner with the owner-question skill: keep it, or
   judge the rule later so that those failures still fail.
4. Record the answer in both entries.

PATH-T073 (PR #390) put the same question for its own rule. The owner
answered it on 2026-12-24, "Allow it (Recommended)", for that rule only (PR
#390's description). The owner also answered, for that rule, the case of the
failed path's CRL download, whatever it would have brought or used up: "Allow
it (Recommended)". Those answers do not carry to PATH-023 or PATH-039: "an
answer does not carry to another question" (owner-question skill, section 3).

Not verified: the variant where a CRL fetch aborts on the first path. Measure
it with the rest.
