//! TIME-005: which certificates are compared with a fractional signing time.
use crate::trust::path_check::*;

/// TIME-005: only the path's anchor is left out of the comparison. An
/// embedded certificate used as an intermediate is compared even when it
/// is a copy of a configured root, as when the comparison ran on the
/// selected chain.
#[test]
fn the_signer_and_every_intermediate_are_compared_with_the_fraction() {
    let root = DecodedCertificate::decode(include_bytes!("../../../../../tests/fixtures/root.der"))
        .unwrap();
    let pe = crate::parse::Pe::parse(include_bytes!(
        "../../../../../tests/fixtures/time-root-not-after-fraction.exe"
    ))
    .unwrap();
    let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
    let leaf = DecodedCertificate::decode(sd.certificate_choices()[0].as_der()).unwrap();
    let at = not_after(&root).as_secs();
    assert!(not_after(&leaf).as_secs() > at);
    let path = [leaf, root];
    assert!(matches!(
        path_check_failure(&path, None, Some(at), &PolicyInputs::RSSIG, &Default::default(), &Budget::default()),
        Ok(Some(PathCheckFailure::ExpiredAtFraction(cert, time)))
            if time == at && cert == &path[1]
    ));
    assert!(matches!(
        path_check_failure(
            &path[..1],
            None,
            Some(at),
            &PolicyInputs::RSSIG,
            &Default::default(),
            &Budget::default()
        ),
        Ok(None)
    ));
    // The signer itself is compared.
    assert!(matches!(
        path_check_failure(&path[1..], None, Some(at), &PolicyInputs::RSSIG, &Default::default(), &Budget::default()),
        Ok(Some(PathCheckFailure::ExpiredAtFraction(cert, _))) if cert == &path[1]
    ));
    // A path whose policies also fail is rejected for its policies, not
    // the fraction: TIME-014 reports the fractional expiry only of a path
    // that passed every other check (PATH-027).
    let signer = DecodedCertificate::decode(include_bytes!(
        "../../../../../tests/fixtures/path-leaf.der"
    ))
    .unwrap();
    let requiring = DecodedCertificate::decode(include_bytes!(
        "../../../../../tests/fixtures/path-policy-require-explicit-critical-ca.der"
    ))
    .unwrap();
    let at = not_after(&requiring).as_secs();
    let policies_fail = [signer, requiring];
    assert!(matches!(
        path_check_failure(
            &policies_fail,
            None,
            Some(at),
            &PolicyInputs::RSSIG,
            &Default::default(),
            &Budget::default()
        ),
        Ok(Some(PathCheckFailure::Policy(
            PolicyFailure::NoValidPolicy,
            None
        )))
    ));
    // Without a fraction nothing is compared here; webpki's whole-second
    // check is the only one.
    assert!(matches!(
        path_check_failure(
            &path,
            None,
            None,
            &PolicyInputs::RSSIG,
            &Default::default(),
            &Budget::default()
        ),
        Ok(None)
    ));
}
