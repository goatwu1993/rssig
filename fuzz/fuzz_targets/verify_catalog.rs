//! A file verified through a security catalog, `Verifier::with_catalog`: the
//! input as the file through a fixed catalog, and as the catalog of a fixed
//! file, under the offline integrity-only policy of the other verify targets.
//! Properties: an accepted result names its catalog, a catalog that lists a
//! file is accepted when it is given alone (CAT-005), and the signature policy
//! `any` accepts every input `all` accepts (POLICY-001). As the file, the input
//! is offered to every text format too: one without a signature has no marker
//! by which it is detected.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rssig_engine::Include;
use rssig_engine::format::Format;
use rssig_engine::parse::WshKind;
use rssig_engine::verify::{SignaturePolicy, Verifier, VerifyOptions, verify_as};

/// Fixed validation time (2027-01-15T07:59:59Z), matching the pinned test clock.
const NOW: u64 = 1_799_999_999;
const CATALOG: &[u8] = include_bytes!("../../tests/fixtures/listing.cat");
const LISTED: &[u8] = include_bytes!("../../tests/fixtures/unsigned.cab");

const TEXT: [Format; 6] = [
    Format::Powershell,
    Format::PowershellXml,
    Format::Wsh(WshKind::VbScript),
    Format::Wsh(WshKind::JScript),
    Format::Wsh(WshKind::Wsf),
    Format::Rdp,
];

/// Whether `file`, of a detected format when none is given, verifies through
/// `catalog`.
fn listed(
    file: &[u8],
    format: Option<Format>,
    catalog: &[u8],
    options: &VerifyOptions<'_>,
) -> bool {
    let verifier = Verifier::new(options).with_catalog(catalog);
    let result = match format {
        Some(format) => verifier.verify_as(file, format),
        None => verifier.verify(file),
    };
    match result {
        Ok(verified) => {
            assert!(verified.catalog().is_some());
            let _ = verified.answer(Include::default().certificates(true));
            true
        }
        Err(rejected) => {
            let _ = rejected.answer();
            false
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut options = VerifyOptions::integrity_only(NOW);
    for allow_sha1 in [false, true] {
        options.allow_sha1 = allow_sha1;
        let mut all = (false, false);
        for signatures in [SignaturePolicy::All, SignaturePolicy::Any] {
            options.signatures = signatures;
            let as_file = listed(data, None, CATALOG, &options);
            let as_catalog = listed(LISTED, None, data, &options);
            assert!(!as_catalog || verify_as(data, Format::Catalog, &options).is_ok());
            for format in TEXT {
                listed(data, Some(format), CATALOG, &options);
            }
            if signatures == SignaturePolicy::All {
                all = (as_file, as_catalog);
            } else {
                assert!(as_file || !all.0, "`any` rejected what `all` accepted");
                assert!(as_catalog || !all.1, "`any` rejected what `all` accepted");
            }
        }
    }
});
