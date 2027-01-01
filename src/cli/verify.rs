//! Verification-only configuration: roots, CRLs, time, and explicit policy.
use super::batch;
use anyhow::{Context, Result, ensure};
use rssig_engine::{
    SignaturePolicy, TrustStore, VerifyOptions,
    domain::{CommandName, FileResult, FileSuccess},
};
use serde_json::Value;
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

/// `--signatures`: the CLI spelling of [`SignaturePolicy`] (POLICY-001).
#[derive(Clone, Copy, clap::ValueEnum)]
enum Signatures {
    /// Every signature, primary and nested, must verify.
    All,
    /// Each primary must verify through itself or one of its nested signatures.
    Any,
}

/// `--include`: what an accepted file's result holds whole when asked
/// (CLI-014, CLI-T021).
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Include {
    /// Each certificate of the verified signatures, and of the errors of
    /// those set aside, once, as PEM.
    Certificates,
    /// Each CRL the trust store held, as PEM in its `crls` entry.
    Crls,
}

#[derive(clap::Args)]
pub(super) struct Args {
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[command(flatten)]
    limits: super::limits::Limits,
    /// Verify cryptography and image integrity without claiming certificate trust.
    #[arg(long, conflicts_with_all = ["roots", "no_system_roots", "crl", "no_revocation", "fetch_crls"])]
    integrity_only: bool,
    /// Additional trusted roots (PEM bundle or DER certificate); repeatable.
    #[arg(long)]
    roots: Vec<PathBuf>,
    #[arg(long)]
    no_system_roots: bool,
    /// Complete, current CRLs (PEM bundle or DER); cover every issuer in each chain.
    #[arg(long)]
    crl: Vec<PathBuf>,
    /// Verify each file through this security catalog (`.cat`), which alone
    /// decides: a file verifies when the catalog does and lists it, signed or
    /// not, and the file's own signature is not checked. A file it does not
    /// list fails. Reported in output.
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Discover and retrieve direct CRLs over bounded public HTTP (opt-in).
    #[arg(long, conflicts_with_all = ["integrity_only", "no_revocation"])]
    fetch_crls: bool,
    /// Explicitly disable revocation checking (reported in output).
    #[arg(long)]
    no_revocation: bool,
    /// Permit legacy SHA-1 CMS/image digests (not SHA-1 certificate chains).
    #[arg(long)]
    allow_sha1: bool,
    /// Allow a legacy Authenticode countersignature (a pre-RFC 3161
    /// timestamp) to carry a signed contentType attribute with the value
    /// id-data, as Microsoft's legacy timestamps do. By default any
    /// contentType in a countersignature is rejected (RFC 5652 section 11.4).
    /// Any other value still fails. Reported in output.
    #[arg(long)]
    allow_countersignature_content_type: bool,
    /// Require a TSA certificate's extKeyUsage to be critical, as RFC 3161
    /// requires. By default it needs only to hold timeStamping alone.
    /// Reported in output.
    #[arg(long, conflicts_with = "integrity_only")]
    require_critical_tsa_eku: bool,
    /// Which signatures must verify: `all` (default) requires every primary
    /// and nested signature; `any` requires each primary signature (the one
    /// of an Authenticode file, each signer of an RDP file, each bundle
    /// member's own) to verify through itself or one of its nested
    /// signatures. A primary envelope
    /// that cannot be parsed, container errors, the nesting and resource
    /// limits, and errors with no code of their own still fail the file.
    /// Reported in output.
    #[arg(long, value_enum, default_value_t = Signatures::All)]
    signatures: Signatures,
    /// Add to the result of a file that verifies, as PEM: `certificates`,
    /// each certificate of its verified signatures once; `crls`, each CRL
    /// its trust store held, in that CRL's `crls` entry. Repeatable. The
    /// result of a file that does not verify gains nothing.
    #[arg(long, value_enum)]
    include: Vec<Include>,
    /// Validation time as Unix seconds. Defaults to the current time.
    #[arg(long = "time")]
    at: Option<u64>,
    /// Compatibility flag; verification results are always JSON.
    #[arg(long, hide = true)]
    json: bool,
}

pub(super) fn execute(args: Args, host: super::Host<'_>) -> Result<(Value, u8)> {
    let super::Host {
        crl_source: source,
        logger,
        system_roots,
    } = host;
    let Args {
        files,
        limits,
        integrity_only,
        roots,
        no_system_roots,
        crl,
        catalog,
        fetch_crls,
        no_revocation,
        allow_sha1,
        allow_countersignature_content_type,
        require_critical_tsa_eku,
        signatures,
        include,
        at,
        json: _,
    } = args;
    limits.validate(&files)?;
    super::limits::validate_paths(&roots, super::limits::MAX_TRUST_FILES)?;
    super::limits::validate_paths(&crl, super::limits::MAX_TRUST_FILES)?;
    super::limits::validate_paths(catalog.as_slice(), 1)?;
    ensure!(
        roots.len() + crl.len() <= super::limits::MAX_TRUST_FILES,
        "at most {} root/CRL files are allowed",
        super::limits::MAX_TRUST_FILES
    );
    let mut trust_remaining = super::limits::TRUST_TOTAL;
    ensure!(
        integrity_only || no_revocation || !crl.is_empty() || fetch_crls,
        "supply --crl or --fetch-crls for revocation checks, or explicitly choose --no-revocation / --integrity-only"
    );
    let mut trust = if integrity_only || no_system_roots {
        TrustStore::default()
    } else {
        // One call site for an embedder's listing and the built-in one, so
        // the TRUST-005 checks run on both alike.
        let (listed, errors) = match system_roots {
            Some(list) => list(),
            None => {
                #[cfg(feature = "system-roots")]
                {
                    crate::roots::native_listing()
                }
                #[cfg(not(feature = "system-roots"))]
                anyhow::bail!(
                    "system roots are unavailable in this build; use --no-system-roots with --roots, or --integrity-only"
                );
            }
        };
        TrustStore::from_system_roots(listed, errors)?
    };
    super::limits::check_trust(&trust)?;
    for path in roots {
        trust
            .add_roots(
                &super::limits::read_trust(&path, &mut trust_remaining)
                    .with_context(|| format!("reading {}", path.display()))?,
            )
            .with_context(|| format!("loading roots from {}", path.display()))?;
        super::limits::check_trust(&trust)?;
    }
    for path in &crl {
        trust
            .add_crl(
                &super::limits::read_trust(path, &mut trust_remaining)
                    .with_context(|| format!("reading {}", path.display()))?,
            )
            .with_context(|| format!("loading CRL from {}", path.display()))?;
        super::limits::check_trust(&trust)?;
    }
    // A catalog that cannot be read ends the command, as a root does; one that
    // does not verify, or is none, is each file's failure.
    let catalog = match &catalog {
        Some(path) => {
            let (bytes, overflow) = super::limits::read_file(path, limits.max_input_bytes)
                .with_context(|| format!("reading {}", path.display()))?;
            ensure!(
                !overflow,
                "the catalog {} exceeds --max-input-bytes ({})",
                path.display(),
                limits.max_input_bytes
            );
            Some(bytes)
        }
        None => None,
    };
    let now = match at {
        Some(at) => at,
        None => SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    };
    let mut options = if integrity_only {
        VerifyOptions::integrity_only(now)
    } else {
        VerifyOptions::trusted_with_revocation(
            &trust,
            now,
            if no_revocation {
                rssig_engine::verify::RevocationPolicy::Disabled
            } else {
                rssig_engine::verify::RevocationPolicy::Required
            },
        )
    };
    options.allow_sha1 = allow_sha1;
    options.allow_countersignature_content_type = allow_countersignature_content_type;
    options.require_critical_tsa_eku = require_critical_tsa_eku;
    options.signatures = match signatures {
        Signatures::All => SignaturePolicy::All,
        Signatures::Any => SignaturePolicy::Any,
    };
    let mut supplied = source;
    batch::execute(
        CommandName::Verify,
        files,
        &limits,
        |path, bytes| {
            // Preserve extension hints even when the filename stem is not UTF-8.
            let hint = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!("input.{e}"));
            let mut verifier = rssig_engine::verify::Verifier::new(&options);
            if let Some(catalog) = &catalog {
                verifier = verifier.with_catalog(catalog);
            }
            if let Some(logger) = logger {
                verifier = verifier.with_logger(logger);
                if logger.enabled(rssig_engine::log::Level::Debug) {
                    logger.log(&rssig_engine::log::Record::new(
                        rssig_engine::log::Level::Debug,
                        rssig_engine::domain::Stage::Input,
                        format_args!("verifying file {path:?} ({} bytes)", bytes.len()),
                    ));
                }
            }
            let verified = if fetch_crls {
                // A built-in source for each file, so what one file does to
                // its source, a DNS timeout included, is nothing to the next
                // (CRL-039).
                let mut http = crate::crl::HttpCrlSource::new();
                let source = supplied.as_deref_mut().unwrap_or(&mut http);
                verifier.verify_with_crl_source(bytes, hint.as_deref(), source)
            } else {
                verifier.verify_with_hint(bytes, hint.as_deref())
            };
            // Only a file that verified gains anything, and before its
            // result is measured (LIMIT-007): a rejected file's result is
            // the same with and without the option. The answer is all the
            // command keeps: the verification and its objects go here.
            match verified {
                Ok(verification) => Ok(verification.answer(
                    rssig_engine::Include::none()
                        .certificates(include.contains(&Include::Certificates))
                        .crls(include.contains(&Include::Crls)),
                )),
                Err(rejection) => Err(batch::Refused::Rejected(Box::new(rejection.answer()))),
            }
        },
        |file, file_hex, answer| {
            FileResult::Success(FileSuccess::new(file, answer).with_file_hex(file_hex))
        },
        FileResult::Failure,
    )
}
