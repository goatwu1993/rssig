# Security policy

rssig verifies signatures, so a bug that makes it accept what it should
reject is a security bug. This page says how to report one, which versions
get fixes, and what counts. What has and has not been reviewed is in the
[security review](docs/security-review.md); read it before relying on rssig
for a security decision.

rssig is pre-release (0.x) and is developed with AI assistance. Its tests,
fixtures and coverage are not an audit or a certification, and no independent
security review has been done
([what exists and what does not](docs/security-review.md#assurance-today)).
It does not reproduce Windows trust policy
([boundaries](docs/boundaries.md)).

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability** (GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).
The report and the discussion stay private until an advisory is published.

If the Security tab shows no **Report a vulnerability** button, private
reporting is not enabled yet. Then open a public issue that only asks the
maintainer for a private channel, with no details of the vulnerability, and
wait for an answer before sending any.

A useful report has:

- the rssig commit or tag, and the platform;
- the exact command line or library call, including `--time`, the roots
  (`--roots`, `--no-system-roots`), CRLs and flags such as `--fetch-crls`,
  `--no-revocation`, `--integrity-only` or `--signatures any`;
- the JSON result rssig printed and the result you expected, with the reason
  (an RFC section, a Microsoft document, or what OpenSSL or Bouncy Castle
  does);
- the smallest input that shows it. Use test keys, never a real private key,
  and do not send proprietary software you may not share.

Do not run untrusted samples on Windows to reproduce a report; rssig never
executes the files it verifies, and a report does not need to either.

There is no bug bounty and no guaranteed response time. The maintainer
answers in the private report, agrees a disclosure date with the reporter,
and publishes a GitHub security advisory with the fix.

## Supported versions

Until 1.0.0 only the newest code is supported:

| Version | Reports accepted | Where the fix ships |
| --- | --- | --- |
| `main`, latest commit | Yes | `main` |
| The latest release tag on GitHub (none yet; 0.2.0 is planned) | Yes | `main` and the next tag, not a patch of this one |
| Any earlier tag or commit | No | — |

A fix lands on `main` and ships in the next tag. Nothing is backported to an
earlier tag before 1.0, so to get a fix, move to the newest tag or `main`.
rssig is not published on crates.io yet; a copy taken from anywhere else is
not supported.

## What counts as a vulnerability

In order of severity:

1. **Accepting what rssig should reject.** A file, signature, certificate
   path, timestamp or CRL that rssig reports as verified (or a status it
   reports as good) when its own documented rules say it must fail: a
   modified file that still verifies, a signature bound to the wrong content,
   a path that ends at a certificate that is not a configured root, a revoked
   certificate accepted, a revocation check silently skipped, an
   integrity-only or revocation-disabled result that the JSON does not mark as
   such. The rules, and what each policy does, are stated by the decision
   entries in [docs/decisions.md](docs/decisions.md); an input that breaks
   one without failing is in scope even where the entry is only Observed.
2. **Unbounded work or a crash on hostile input.** A panic, an abort, memory
   or time beyond the documented [verification budgets](docs/verification-budgets.md),
   [parser bounds](docs/parser-bounds.md) and [host limits](docs/host-limits.md),
   or a hang, on any file, root, CRL, or HTTP response rssig reads. This
   includes the `parse` command.
3. **A network request an input can provoke** that rssig does not allow:
   any request without `--fetch-crls`, or one that the built-in source's
   [fetch policy](docs/crl-retrieval.md) refuses, such as a request to a
   private, reserved or local address, a scheme or port other than public
   HTTP on port 80, a redirect that is not revalidated, or more requests,
   URLs or bytes than the limits there.
4. **Rejecting a valid file in a way an attacker can use.** A correctly
   signed file that rssig rejects, outside a documented boundary, when an
   attacker can make a valid signature look invalid in a way a user would act
   on. Any other false rejection is an ordinary bug: report it in a public
   issue.

A result that disagrees with Windows is not by itself a vulnerability (see
below), but say so in the report if you know it.

## Out of scope

- **Windows policy parity.** rssig does not claim to make the same decision
  as Windows (WinVerifyTrust, SignTool, AppLocker, SmartScreen, Windows
  Defender Application Control, or Windows' own root and distrust lists). A
  file that Windows rejects and rssig accepts is in scope only when rssig's
  own rules should have rejected it.
- **What [docs/boundaries.md](docs/boundaries.md) lists as not implemented**,
  such as OCSP, AIA fetching, HTTPS or LDAP CRL retrieval, catalog signatures,
  delta and indirect CRLs, RSA-PSS, and the formats rssig does not verify. A
  file in an unsupported format that rssig rejects is working as documented.
- **The roots you configure.** The OS root store, or the `--roots` files you
  pass, decide what is trusted. A root store that trusts an attacker's
  certificate is outside rssig.
- **Explicitly selected weaker policies,** when the JSON reports them,
  doing what `rssig verify --help` and the [verification-mode decisions](docs/policy.md)
  say: `--integrity-only` checks signatures and file integrity but claims no
  certificate trust or revocation; `--no-revocation` skips revocation
  checking only; `--allow-sha1` permits SHA-1 image, CMS and timestamp
  digests, not SHA-1 certificate chains; `--signatures any` accepts a file
  when each primary signature verifies through itself or one of its nested
  signatures
  ([POLICY-001](docs/policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)).
  A policy that skips more than that, or a result that does not report the
  policy it ran under, is in scope.
- **The test fixtures** under `tests/fixtures/`. They are signed with
  public, deterministic test-only keys and are never to be trusted outside
  the tests.
- **The reference implementations** (OpenSSL, Bouncy Castle, osslsigncode,
  jsign, relic). Report their bugs to them.
