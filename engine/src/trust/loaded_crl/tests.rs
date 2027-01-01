//! Tests of what is read of a CRL, and how often.
mod crl_entries_found_by_serial;
mod crl_names_read_one_at_a_time;
pub(in crate::trust) mod crl_scopes_read_once;
mod crl_signatures_checked_once;
pub(in crate::trust) mod crls_read_whole_once;
pub(in crate::trust) mod fresh_crl_scope;
mod names_openssl_alone_finds_equal;

/// Each signature algorithm of a CRL that rssig maps to a digest asks for that
/// digest, and no other algorithm asks for one.
#[test]
fn a_crl_signature_algorithm_asks_for_its_digest() {
    use crate::crypto::Hash;
    let asked = |algorithm: &str| {
        let mut asked = None;
        let signature = ::der::asn1::BitString::from_bytes(&[0; 64]).unwrap();
        let verified =
            super::signed_by(&[], &algorithm.parse().unwrap(), &signature, &mut |hash| {
                asked = Some(hash);
                hash.digest(b"")
            });
        assert_eq!(verified, asked.map(|_| false), "{algorithm}");
        asked
    };
    for (algorithm, hash) in [
        ("1.2.840.10045.4.3.1", None),
        ("1.2.840.10045.4.3.2", Some(Hash::Sha256)),
        ("1.2.840.10045.4.3.3", Some(Hash::Sha384)),
        ("1.2.840.10045.4.3.4", Some(Hash::Sha512)),
        ("1.2.840.113549.1.1.5", None),
        ("1.2.840.113549.1.1.11", Some(Hash::Sha256)),
        ("1.2.840.113549.1.1.12", Some(Hash::Sha384)),
        ("1.2.840.113549.1.1.13", Some(Hash::Sha512)),
        ("1.2.840.113549.1.1.14", None),
    ] {
        assert_eq!(asked(algorithm), hash, "{algorithm}");
    }
}
