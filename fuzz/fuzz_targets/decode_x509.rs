//! The certificate and CRL objects (`x509::Certificate`, `x509::Crl`,
//! LIB-T037) on arbitrary bytes: `from_der`, every reader, `to_pem` and
//! `inspect::certificate`. Trust loading is the oracle for what decodes: an
//! object is made of exactly the DER `TrustStore::add_roots` or `add_crl`
//! decodes, and the PEM an object writes loads as its DER does. An object
//! keeps the bytes it was given, and its report names them. Each reader of a
//! certificate gives what the report holds for the field, every member of
//! it; the readers of a CRL's header are called and what they give is
//! compared with nothing, since only a verification that lists a CRL gives
//! its report.
#![no_main]

use core::fmt::Debug;

use libfuzzer_sys::fuzz_target;
use rssig_engine::{
    TrustLoadError, TrustLoadErrorCode, TrustStore, inspect,
    x509::{Certificate, Crl},
};

/// Whether trust loading decoded the certificate it was given: it loads, or
/// decodes and is no anchor rssig can use.
fn decoded(loaded: &Result<(), TrustLoadError>) -> bool {
    match loaded {
        Ok(()) => true,
        Err(error) => error.code() == TrustLoadErrorCode::UnsupportedAnchor,
    }
}

/// A value as `{:?}` prints it, every member included: most of the report's
/// types have no `PartialEq`.
fn shown<T: Debug>(value: &T) -> String {
    format!("{value:?}")
}

/// One decoded extension as its reader gives it, beside the report's member
/// for it: the same value or absence, or a reader's error, which the report
/// holds as nothing and which is added to `errors` with the extension's OID.
fn beside<T: Debug, R: Debug>(
    read: Result<Option<T>, R>,
    reported: &Option<T>,
    oid: &'static str,
    errors: &mut Vec<(&'static str, String)>,
) {
    match read {
        Ok(read) => assert_eq!(shown(&read), shown(reported)),
        Err(reason) => {
            assert!(reported.is_none());
            errors.push((oid, shown(&reason)));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Trust loading reads input that starts with a PEM marker, after
    // whitespace, as PEM; an object is made from DER alone.
    let der_input = !data.trim_ascii_start().starts_with(b"-----BEGIN");

    let certificate = Certificate::from_der(data);
    let loaded = TrustStore::default().add_roots(data);
    if der_input {
        assert_eq!(certificate.is_ok(), decoded(&loaded));
    }
    match certificate {
        Ok(certificate) => {
            assert_eq!(certificate.der(), data);
            assert_eq!(certificate, certificate.clone());
            let report = inspect::certificate(&certificate);
            assert_eq!(report.sha256, certificate.sha256());
            let hex: String = data.iter().map(|octet| format!("{octet:02x}")).collect();
            assert_eq!(report.der_hex, hex);
            assert_eq!(report.version, certificate.version());
            assert_eq!(report.serial_number, certificate.serial_number());
            assert_eq!(shown(&report.subject), shown(&certificate.subject()));
            assert_eq!(shown(&report.issuer), shown(&certificate.issuer()));
            assert_eq!(report.not_before, certificate.not_before());
            assert_eq!(report.not_after, certificate.not_after());
            assert_eq!(
                shown(&report.public_key_algorithm),
                shown(&certificate.public_key_algorithm())
            );
            assert_eq!(
                shown(&report.signature_algorithm),
                shown(&certificate.signature_algorithm())
            );
            assert_eq!(shown(&report.extensions), shown(&certificate.extensions()));
            // A decoded extension the report has is the one its reader
            // gives, and the report lists a reader's error as undecoded,
            // with the reader's reason, in this order.
            let mut errors = Vec::new();
            beside(
                certificate.basic_constraints(),
                &report.basic_constraints,
                "2.5.29.19",
                &mut errors,
            );
            beside(
                certificate.key_usage(),
                &report.key_usage,
                "2.5.29.15",
                &mut errors,
            );
            beside(
                certificate.extended_key_usage(),
                &report.extended_key_usage,
                "2.5.29.37",
                &mut errors,
            );
            let undecoded: Vec<_> = report
                .undecoded_extensions
                .iter()
                .map(|listed| (listed.oid.as_str(), shown(&listed.reason)))
                .collect();
            assert_eq!(errors, undecoded);
            let pem = TrustStore::default().add_roots(certificate.to_pem().as_bytes());
            assert_eq!(pem.is_ok(), loaded.is_ok());
            assert!(decoded(&pem));
        }
        Err(error) => {
            let _ = format!("{error:#}");
        }
    }

    let crl = Crl::from_der(data);
    let mut store = TrustStore::default();
    let loaded = store.add_crl(data).is_ok();
    if der_input {
        assert_eq!(crl.is_ok(), loaded);
    }
    match crl {
        Ok(crl) => {
            assert_eq!(crl.der(), data);
            assert_eq!(crl, crl.clone());
            assert_eq!(crl.sha256().len(), 64);
            let _ = (crl.issuer(), crl.this_update(), crl.next_update());
            let _ = (crl.signature_algorithm(), crl.extensions());
            // The PEM is the same CRL to a store that holds the DER.
            store
                .add_crl(crl.to_pem().as_bytes())
                .expect("the PEM of a CRL loads");
            assert_eq!(store.crl_count(), 1);
        }
        Err(error) => {
            let _ = format!("{error:#}");
        }
    }
});
