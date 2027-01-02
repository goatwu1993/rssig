# Injected diagnostic logging

rssig has no global logger and no logging dependency. The engine writes to no
stream and emits nothing unless the caller supplies a `rssig_engine::log::Logger`.
Logging is available with `verify-core`, including `no_std + alloc` builds.

```rust
use rssig_engine::{Rejection, Verification};
use rssig_engine::{log::{Level, Logger, Record}, verify::{Verifier, VerifyOptions}};
use std::sync::Mutex;

struct Lines(Mutex<Vec<String>>);
impl Logger for Lines {
    fn enabled(&self, level: Level) -> bool { level >= Level::Info }
    fn log(&self, record: &Record<'_>) {
        self.0.lock().unwrap().push(format!("{:?} {} {}", record.level, record.stage, record.message));
    }
}

fn verify_logged(bytes: &[u8]) -> Result<(Verification, Vec<String>), Rejection> {
    let lines = Lines(Mutex::new(Vec::new()));
    let options = VerifyOptions::integrity_only(1800000000);
    let verification = Verifier::new(&options).with_logger(&lines).verify(bytes)?;
    Ok((verification, lines.0.into_inner().unwrap()))
}
```

## Interface

- `Logger::log(&self, &Record)` receives each record. `Logger::enabled(level)`
  defaults to `true`; return `false` to skip a level before its record is built.
  `Logger` requires `Sync`, so a `Verifier` with a logger can still be shared
  across threads. Keep interior state in atomics or a lock.
- `Record` has a `level`, the verification `stage` (the same `domain::Stage` that
  errors carry), and a lazily formatted `message`. `Level` is ordered
  `Debug < Info < Warn`. Both types are non-exhaustive; an application that reports its own steps
  through the same logger builds a record with `Record::new`.
- `verify::Verifier::new(&options).with_logger(&logger)` offers `verify`,
  `verify_with_hint`, `verify_as` and, with the engine's `retrieval` feature, `verify_with_crl_source`.
  Without a logger and a catalog each behaves exactly like the free function of the same name.
- `cli::run_with_host(argv, stdout, stderr, Host::new().with_logger(&logger))`
  injects a logger into the in-process CLI. `Host` also carries the optional
  `CrlSource` and an optional system-root listing
  (`Host::with_system_roots`), so all can be supplied together.

Every existing free function keeps its signature and logs nothing.
`VerifyOptions` gained the public field `signatures` (POLICY-T001), so a
struct literal sets it; see the
[migration notes](library.md#reports-name-the-signature-policy-and-every-signatures-outcome).

## What is logged

| Level | Stage | Event |
| --- | --- | --- |
| `Warn` | `configuration` | Integrity-only policy, disabled revocation, permitted SHA-1 content digests, or the signature policy `any`; once per verification |
| `Warn` | the failure's stage | Under `--signatures any`, each signature whose own failure is set aside, with its nesting depth, code and message |
| `Warn` | `cms` | Under `--signatures any`, a failed signature whose unsigned attributes cannot be read, so its nested signatures are not checked |
| `Warn` | the error's stage | The typed failure that ended verification, with its code and message |
| `Warn` | `revocation` | A certificate on the accepted path with good status is listed by an authenticated CRL that did not count (not current, older than the deciding CRL and not signed by the issuer's own key beside a deciding CRL of another, not covering it, or listing it only as removed by a delta CRL or as another CA's; CRL-013, CRL-016, CRL-087); once per such certificate, and so for one on the own path of a CRL signer whose CRL decided a status there (CRL-007), with the signer |
| `Warn` | `revocation` | A listing discounted on the accepted path, with its reasonCode and revocationDate: a timestamped signer's, dated after the signing time (TIME-015), or a TSA's, dated after its token's time (TIME-017); and the number of other CRLs as new as the deciding one whose listing was discounted alike |
| `Warn` | `revocation` | A certificate the only usable CRL lists only with reasonCode removeFromCRL, which releases it (CRL-086), on the same paths |
| `Info` | `cms` | Each verified signer: subject and certificate SHA-256 |
| `Info` | `revocation` | Each CRL request made through a `CrlSource` |
| `Debug` | `revocation` | The number of CRLs of a certificate that rssig read under another certified key of its issuer (CRL-007), when there is one, on each path of the signer or TSA it checks |
| `Debug` | `input`, `cms`, `timestamp`, `certificate_chain`, `revocation` | Detected format and size, CMS signer/certificate counts, digest match, timestamp, validated path length and revocation status, retrieval passes and response sizes |

The CLI adds one `Debug`/`input` record naming each file before it is verified.

A record names an error code, a stage and a certificate-policy failure as
the JSON result writes them, and a revocation status by the name the library's
`RevocationStatus` has
(`verification failed (invalid_signature): …`, `revocation status good`,
`certificate policies: malformed_extension: extension 2.5.29.32 in "CN=Signer"`,
the last by the error's `details.reason`, extension and certificate), never by
Rust `Debug` text (`InvalidSignature`, `Good`). `ErrorCode`, `Stage` and
`RevocationStatus` have `as_str` and `Display` for those names, so a sink
writes `record.stage` the same way. A CRL body that named no URL is said to
(`naming no URL`). Text a record quotes, Debug-escaped (see "Limits"), is the
input's (a subject, a URL, a file name) or a message that may carry it (the
error a CRL source gave, in `CRL evidence missing`); that message is also
written in `crl_retrieval.failures`, where the JSON result's own check reads
it. The spec runner runs every case in `tests/cases.json` without a logger, as
pinned, and with one, on another thread so the differentials' per-thread
counts stay the pinned runs' (LIB-T026). It fails a case whose output, CRL
requests, certificates asked about or the problems its CRL source finds with
the case differ, or one of whose records
carries, outside its quotations (double-quoted text, and a single-quoted word,
as a parser's message quotes the input's: `expected 'BlockMap' tag`):

- a quotation that does not close (a record's own words carry no `"`; a `"`
  written as a character, `'"'`, as an XML parser's message names a byte, is
  no quotation);
- a tuple or struct value (`Some(`, `Name { field: `), or `None`;
- a name of `ErrorCode`, `RevocationStatus`, `DigestAlgorithm`,
  `VerifiedFormat` or `DatedRevocationReason`, the result enums records
  write (`InvalidSignature`, `Good`, `Sha256`, `PeAuthenticode`,
  `Superseded`);
- a `Stage` name (`Cms`, `CertificateChain`), but `Input`, `Certificate`,
  `Timestamp` and `Revocation`, which are words an error message may start a
  sentence with, only inside a sentence (`at stage Certificate`,
  `(Timestamp)`);
- a certificate-policy failure's name of two words or more (`NoValidPolicy`);
- a name of an error enum whose `Debug` text messages once carried, of two
  words or more, as the JSON result's own check finds them (LIB-T021);
- a name of two words or more of any other result enum
  (`RepeatedExtension`), but those of `RdpSignScope`, `OidName`,
  `KeyUsageName` and `NameAttributeName`, which are words of the input or of
  a specification that an error message may repeat (an RDP `signscope` names
  `GatewayHostname`); no record writes their values.

The run also fails when no case produces one of the five records LIB-T026
rewrote: the failure that ended verification, a signature set aside under
`any`, the revocation status, a path rejected for its certificate policies,
and a CRL body with or without a URL.

## Limits

- A record is a diagnostic, not a verdict. A "signer verified" record can be
  followed by a failure of a later signer, nested signature or bundle child.
  Only the returned `Verification` or `Rejection` states the
  outcome. A logger cannot change it: results and errors are identical with
  and without one.
- A `Warn` record is not a warning of the result. A result's `warnings`
  ([library.md](library.md#warnings)) are part of its answer, each a code,
  and are the same with or without a logger. An integrity-only policy,
  disabled revocation and a discounted listing have both a record above and a
  warning (`trust_not_checked`, `revocation_not_checked`,
  `revoked_after_signing`). A listing that did not count, a release by
  removeFromCRL, permitted SHA-1 content digests and nested signatures that
  were not checked are records only (CLI-T022), and a status that a CRL
  without nextUpdate decided is a warning only
  (`decided_without_next_update`).
- Messages are unstable prose. Match error codes, stages and the result's
  members, never message text.
- Messages can quote text derived from untrusted input, such as certificate
  subjects and CRL URLs. That text is Rust-debug-escaped, but a sink must still
  treat every message as untrusted data.
- No limit of a verification counts its logging. A
  sink bounds its own retention and I/O, and must not panic or block.
- `verify_parsed_*` entry points and the `parse` command do not log.
- The `rssig` binary has no logging flag and injects no logger, so its stdout
  and stderr contract is unchanged.
