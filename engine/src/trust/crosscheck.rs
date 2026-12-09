//! Test-only revocation cross-check (CRL-T011), compiled only with the
//! `revocation-crosscheck` feature, which only the test targets enable.
//!
//! rssig decides revocation alone. This module re-runs webpki's own
//! revocation check on the accepted path with the CRLs rssig chose, the check
//! rssig ran in production before CRL-T011, and panics if the two disagree. It
//! guards the parts webpki can judge independently: serial lookup, the CRL
//! signature under the adapter, scope and expiry of the chosen CRLs. It
//! cannot judge which CRL rssig chose.
//!
//! It never changes a result: the unbudgeted algorithms are used so budgets
//! are not charged, and nothing is logged.
use super::path::AcceptedPath;
use super::{ChosenCrl, LoadedCrl, lists_releasing, same_name_different_keys, webpki_crl};
use crate::crypto::ALGORITHMS;
use alloc::vec::Vec;
use core::time::Duration;
use rustls_pki_types::{CertificateDer, UnixTime};

/// Panic unless webpki rejects the accepted path exactly when rssig does.
/// `rejects` is rssig's decision for the path after its per-certificate
/// evaluation accepted every certificate on it. The path is the seam's
/// (`path.rs`): the signer, its intermediates, and the configured roots its
/// anchor stands for, the first of which is the anchor webpki is given.
///
/// webpki judges CRL freshness at `validation_time`, rssig at `now`. They
/// cannot disagree on freshness: a timestamp later than `now` is rejected
/// (`timestamp_in_future`, pinned in `tests/cases.json`), so
/// `validation_time <= now`, and a CRL current at `now` is current at any
/// earlier time.
#[allow(clippy::too_many_arguments)]
pub(super) fn confirm(
    signer: &CertificateDer<'_>,
    path: &AcceptedPath,
    roots: &[CertificateDer<'static>],
    validation_time: u64,
    eku: &'static [u8],
    chosen: &[ChosenCrl],
    crls: &[LoadedCrl],
    rejects: bool,
) {
    // A path with a certificate webpki cannot read by design, a critical
    // policy extension (PATH-027, the path differential's predicted
    // difference), gives webpki nothing to check: it is not cross-checked.
    if core::iter::once(signer.as_ref())
        .chain(path.intermediates.iter().map(|der| der.as_ref()))
        .any(super::rssig_path::has_predicted_difference)
    {
        return;
    }
    let leaf = webpki::EndEntityCert::try_from(signer).expect("the signer the search accepted");
    // webpki's own parse of each chosen CRL's original bytes
    // (`webpki_crl::parsed`). A CRL without nextUpdate does not parse, as
    // webpki requires one; rssig's reader judged such a CRL on a stand-in,
    // and uses it (CRL-002, CRL-T098), so it is left out below.
    let parsed: alloc::collections::BTreeMap<usize, _> = chosen
        .iter()
        .map(|choice| (choice.index, webpki_crl::parsed(&crls[choice.index].bytes)))
        .collect();
    // Read as webpki reads every certificate, for its raw issuer bytes.
    // `EndEntityCert::try_from` is `Cert::from_der` alone in webpki 0.103.16
    // (`end_entity.rs`, `try_from`), with no end-entity rule, so a CA reads
    // as it does on a path; the webpki builder already parsed each of these.
    let intermediates: Vec<webpki::EndEntityCert<'_>> = path
        .intermediates
        .iter()
        .map(|der| webpki::EndEntityCert::try_from(der).expect("a path certificate"))
        .collect();
    // webpki matches a CRL to a certificate by exact raw issuer bytes. rssig
    // also matches one by RFC 5280 name comparison (CRL-041), which webpki
    // cannot judge: it finds no CRL for that certificate. Whether that
    // happened is read from the same raw bytes webpki compares, for the
    // path's certificates in the order their CRLs were chosen. On such a path
    // webpki is asked to allow an unknown status, so every certificate whose
    // CRL it can find is still checked (serial, signature, scope, expiry).
    let issuers = core::iter::once(leaf.issuer()).chain(intermediates.iter().map(|c| c.issuer()));
    let matched: Vec<bool> = chosen
        .iter()
        .zip(issuers)
        .map(|(choice, issuer)| {
            parsed[&choice.index]
                .as_ref()
                .is_ok_and(|crl| webpki::CertRevocationList::from(crl.clone()).issuer() == issuer)
        })
        .collect();
    let lenient = matched.iter().any(|&matched| !matched);
    // webpki picks a CRL by issuer name alone. On a self-issued key rollover
    // whose CRLs each name their issuer's key (two issuers of one name with
    // different keys), rssig gives each certificate its own key's CRL; webpki
    // can only check the signer with the signer's CRL. Decided from the CRL
    // data, not from `rejects`, so a wrong rssig verdict cannot hide itself.
    // The pairs come from the helper rssig's own rule uses, so they cannot
    // drift.
    let key_rollover = same_name_different_keys(chosen).next().is_some()
        && same_name_different_keys(chosen)
            .all(|(first, second)| first.names_issuer && second.names_issuer);
    let mut indices: Vec<usize> = if key_rollover {
        chosen.iter().take(1).map(|c| c.index).collect()
    } else {
        chosen.iter().map(|c| c.index).collect()
    };
    // A chosen CRL without nextUpdate is a feature webpki lacks: webpki is
    // not given it, and its certificate, which webpki then finds no CRL
    // for, is allowed an unknown status (`lenient`, as `matched` is false
    // for a CRL webpki cannot parse). A path with no other chosen CRL gives
    // webpki nothing to check: on a key rollover, where only the signer's
    // CRL is given, that is any path whose signer's CRL lacks nextUpdate
    // (CRL-T100).
    // Every accepted path has a chosen CRL per certificate.
    assert!(
        !chosen.is_empty(),
        "CRL-T011 revocation cross-check: an accepted path has no chosen CRL"
    );
    indices.retain(|&index| crls[index].tbs.next_update.is_some());
    if indices.is_empty() {
        return;
    }
    indices.sort_unstable();
    indices.dedup();
    let picked: Vec<webpki::CertRevocationList<'_>> = indices
        .iter()
        .filter_map(|index| parsed[index].clone().ok())
        .map(webpki::CertRevocationList::from)
        .collect();
    // Apart from one without nextUpdate (left out above), rssig never
    // chooses a CRL that webpki cannot parse (it reports it as `invalid_crl`
    // and sets it aside). If rssig starts to accept other CRL features
    // webpki lacks (CRL-T006), skip those paths here on purpose.
    assert!(
        picked.len() == indices.len(),
        "CRL-T011 revocation cross-check: a chosen CRL is missing or webpki cannot parse it"
    );
    let picked_refs: Vec<_> = picked.iter().collect();
    let options = webpki::RevocationOptionsBuilder::new(&picked_refs)
        .expect("at least one CRL, checked above")
        .with_depth(if key_rollover {
            webpki::RevocationCheckDepth::EndEntity
        } else {
            webpki::RevocationCheckDepth::Chain
        })
        .with_status_policy(if lenient {
            webpki::UnknownStatusPolicy::Allow
        } else {
            webpki::UnknownStatusPolicy::Deny
        })
        .with_expiration_policy(webpki::ExpirationPolicy::Enforce)
        .build();
    let anchor = [webpki::anchor_from_trusted_cert(
        path.anchor_roots
            .first()
            .and_then(|index| roots.get(*index))
            .expect("the accepted path's anchor stands for a configured root"),
    )
    .expect("a configured root loads as an anchor")];
    let confirmed = leaf.verify_for_usage(
        ALGORITHMS,
        &anchor,
        &path.intermediates,
        UnixTime::since_unix_epoch(Duration::from_secs(validation_time)),
        webpki::KeyUsage::required_if_present(eku),
        Some(options),
        None,
    );
    // webpki revokes on any entry for the serial; rssig releases a listing
    // whose entries are all removeFromCRL when its CRL alone decides
    // (CRL-016, CRL-T078). Read from the CRL data, not from `rejects`: on a
    // path where a chosen CRL lists its certificate that way, webpki cannot
    // judge the path. Where it finds that CRL for a certificate it checks
    // (by exact issuer bytes; with a key rollover, the signer alone), it must
    // see the listing, so serial lookup is still checked. The rest of such a
    // path is not cross-checked (TEST-T033).
    let released: Vec<bool> = chosen
        .iter()
        .zip(core::iter::once(signer).chain(path.intermediates.iter()))
        .map(|(choice, der)| {
            let certificate = <x509_cert::Certificate as ::der::Decode>::from_der(der)
                .expect("a path certificate");
            let serial = certificate.tbs_certificate.serial_number.as_bytes();
            let crl = &crls[choice.index];
            lists_releasing(&crl.tbs, serial)
        })
        .collect();
    if released.iter().any(|&released| released) {
        let seen =
            (0..released.len()).any(|at| released[at] && matched[at] && (!key_rollover || at == 0));
        if seen {
            assert!(
                matches!(confirmed, Err(webpki::Error::CertRevoked)),
                "CRL-T011 revocation cross-check: webpki did not see a removeFromCRL listing, \
                 returned {:?}",
                confirmed.err(),
            );
        }
        return;
    }
    // When lenient, webpki accepting a path rssig rejects proves nothing: the
    // rejection may be for the certificate webpki found no CRL for. Every
    // other outcome is still compared.
    if lenient && rejects && confirmed.is_ok() {
        return;
    }
    assert!(
        confirmed.is_err() == rejects,
        "CRL-T011 revocation cross-check: rssig {} the accepted path, webpki returned {:?}",
        if rejects { "rejects" } else { "accepts" },
        confirmed.err(),
    );
}
