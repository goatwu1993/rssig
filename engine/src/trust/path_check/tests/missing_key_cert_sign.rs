//! PATH-035: which CA of a path a missing keyCertSign is reported of.
use crate::trust::path_check::*;

/// PATH-035: of two CAs on one path that lack keyCertSign, the nearest to
/// the signer is named, with a lifetime signing time, which reads the whole
/// path first, as without one.
#[test]
fn the_ca_nearest_the_signer_without_key_cert_sign_is_named() {
    let [signer, first, second] = [
        include_bytes!("../../../../../tests/fixtures/path-leaf-no-ku.der").as_slice(),
        include_bytes!("../../../../../tests/fixtures/path-leaf.der"),
        include_bytes!("../../../../../tests/fixtures/path-leaf-noncritical.der"),
    ]
    .map(|der| DecodedCertificate::decode(der).unwrap());
    for path in [
        [signer.clone(), first.clone(), second.clone()],
        [signer, second, first],
    ] {
        assert_ne!(path[1], path[2]);
        for lifetime_signed_at in [None, Some(1_800_000_000)] {
            assert!(matches!(
                path_check_failure(
                    &path,
                    lifetime_signed_at,
                    None,
                    &PolicyInputs::RSSIG,
                    &Default::default()
                ),
                Ok(Some(PathCheckFailure::LacksCertSign(cert))) if cert == &path[1]
            ));
        }
    }
}
