//! Tests of the path differential itself (PATH-T028): it panics on each kind
//! of difference a builder could have from webpki, it compares every search
//! but one during which the caller's budget refused a charge, and nothing
//! else skips one. Each
//! planted builder is rssig's, changed in one way.
use super::*;
use crate::trust::path::Decisive;
use crate::trust::rssig_path::tests::forge::{self, Cert as Forged, NOW};
use crate::trust::rssig_path::{PathError, Rssig};
use crate::trust::webpki_path::Webpki;
use crate::verify::budget::Counter;
use alloc::{string::ToString, vec, vec::Vec};

/// A search's inputs, all DER.
struct Inputs {
    signer: Vec<u8>,
    candidates: Vec<Vec<u8>>,
    roots: Vec<Vec<u8>>,
}

/// root (key 1) -> "issuer" -> leaf, with `issuers` as the candidates.
fn inputs(leaf: &Forged, issuers: &[&Forged]) -> Inputs {
    Inputs {
        signer: leaf.der(),
        candidates: issuers.iter().map(|c| c.der()).collect(),
        roots: vec![Forged::ca("root", 1, "root", 1).der()],
    }
}

/// Two issuers of one name and key, by serial: two candidate paths.
fn two_paths() -> Inputs {
    let first = Forged::ca("issuer", 2, "root", 1);
    let mut second = first.clone();
    second.serial = forge::tlv(0x02, &[77]);
    inputs(
        &Forged::leaf("publisher", 3, "issuer", 2),
        &[&first, &second],
    )
}

/// The issuer expired 100 seconds before NOW; the signer is valid from
/// before it expired until after NOW.
fn expired_issuer() -> Inputs {
    let mut ca = Forged::ca("issuer", 2, "root", 1);
    ca.validity = forge::validity(NOW - 200, NOW - 100);
    let mut leaf = Forged::leaf("publisher", 3, "issuer", 2);
    leaf.validity = forge::validity(NOW - 150, NOW + 100);
    inputs(&leaf, &[&ca])
}

/// Search `inputs` with webpki, rssig's check giving `verdict(i)` to the
/// i-th candidate, then compare `B` with it under `budget`; the panic
/// message, if the differential panicked.
fn compare<B: PathBuilder>(
    inputs: &Inputs,
    verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
    budget: &Budget,
) -> Option<String> {
    let signer = CertificateDer::from(inputs.signer.as_slice());
    let roots: Vec<CertificateDer<'static>> = inputs
        .roots
        .iter()
        .map(|r| CertificateDer::from(r.clone()))
        .collect();
    let candidates: Vec<CertificateDer<'static>> = inputs
        .candidates
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let request = PathRequest {
        candidates: &candidates,
        time: NOW,
        usage: forge::CODE_SIGNING,
        budget,
        algorithms: crate::crypto::ALGORITHMS,
    };
    let recording = Recording::new(budget);
    let offered = Cell::new(0);
    let webpki = Webpki::search(
        &Webpki::signer(&signer).unwrap(),
        &Webpki::anchors(&roots).unwrap(),
        &request,
        &|candidate| {
            let at = offered.get();
            offered.set(at + 1);
            recording.record(candidate, verdict(at))
        },
    );
    panic_of(|| {
        compare_search::<B>(&signer, &roots, &request, recording, &webpki);
    })
}

/// The message `f` panicked with, if it did.
fn panic_of(f: impl FnOnce()) -> Option<String> {
    ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(f))
        .err()
        .map(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        })
}

#[track_caller]
fn assert_difference(message: Option<String>, what: &str) {
    let message = message.expect("the differential found no difference");
    assert!(message.starts_with(DIFFERENCE), "{message}");
    assert!(message.contains(what), "{message}");
}

/// Declare a builder that is rssig's but for `search`.
macro_rules! planted {
    ($name:ident, |$signer:ident, $anchors:ident, $request:ident, $check:ident| $search:expr) => {
        struct $name;
        impl PathBuilder for $name {
            type Signer<'a> = <Rssig as PathBuilder>::Signer<'a>;
            type Anchors<'a> = <Rssig as PathBuilder>::Anchors<'a>;
            const SEARCH_WORK: usize = Rssig::SEARCH_WORK;
            fn signer<'a>(der: &'a CertificateDer<'a>) -> anyhow::Result<Self::Signer<'a>> {
                Rssig::signer(der)
            }
            fn anchors<'a>(
                roots: &'a [CertificateDer<'static>],
            ) -> anyhow::Result<Self::Anchors<'a>> {
                Rssig::anchors(roots)
            }
            fn search(
                $signer: &Self::Signer<'_>,
                $anchors: &Self::Anchors<'_>,
                $request: &PathRequest<'_>,
                $check: &dyn Fn(&CandidatePath<'_>) -> Result<(), PathRejection>,
            ) -> Result<AcceptedPath, Box<SearchFailure>> {
                $search
            }
        }
    };
}

// Offers the candidates in reverse order.
planted!(Reordered, |signer, anchors, request, check| {
    let mut reversed = request.candidates.to_vec();
    reversed.reverse();
    let request = PathRequest {
        candidates: &reversed,
        ..*request
    };
    Rssig::search(signer, anchors, &request, check)
});

// Judges validity 120 seconds early: it accepts an issuer that expired 100
// seconds before the search's time.
planted!(AcceptsExpired, |signer, anchors, request, check| {
    let request = PathRequest {
        time: request.time - 120,
        ..*request
    };
    Rssig::search(signer, anchors, &request, check)
});

// Reports another decisive failure.
planted!(OtherDecisive, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, check).map_err(|mut failure| {
        failure.decisive = match failure.decisive {
            Decisive::Builder => Decisive::UnknownIssuer,
            _ => Decisive::Builder,
        };
        failure
    })
});

// Reports another message.
planted!(OtherReport, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, check).map_err(|mut failure| {
        failure.report.message.push_str(" (planted)");
        failure
    })
});

// Keeps the rejections in another order.
planted!(OtherRejections, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, check).map_err(|mut failure| {
        failure.rejections.reverse();
        failure
    })
});

// Stops after the first candidate, accepting it whatever rssig's check said.
planted!(StopsEarly, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, &|candidate| {
        let _ = check(candidate);
        Ok(())
    })
});

// Fails where rssig's would accept.
planted!(FailsInstead, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, check).and_then(|_| {
        Err(Box::new(SearchFailure {
            rejections: Vec::new(),
            decisive: Decisive::UnknownIssuer,
            report: PathError::UnknownIssuer.report(),
        }))
    })
});

// Accepts where rssig's would fail, after offering the same candidates.
planted!(AcceptsInstead, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, check).or_else(|_| {
        Ok(AcceptedPath {
            intermediates: Vec::new(),
            anchor_roots: vec![0],
        })
    })
});

// Accepts the same path as standing for other roots.
planted!(OtherRoots, |signer, anchors, request, check| {
    Rssig::search(signer, anchors, request, check).map(|mut path| {
        path.anchor_roots.push(7);
        path
    })
});

#[test]
fn a_builder_that_ends_otherwise_differs() {
    let budget = Budget::default();
    assert_difference(
        compare::<FailsInstead>(&two_paths(), &|_| Ok(()), &budget),
        "it fails (certificate chain validation failed: UnknownIssuer), webpki accepts",
    );
    assert_difference(
        compare::<AcceptsInstead>(&expired_issuer(), &|_| Ok(()), &budget),
        "it accepts intermediates [], anchor roots [0], webpki fails",
    );
    assert_difference(
        compare::<OtherRoots>(&two_paths(), &|_| Ok(()), &budget),
        "anchor roots [0, 7], webpki accepts",
    );
}

#[test]
fn rssigs_builder_agrees_where_each_planted_one_differs() {
    let budget = Budget::default();
    assert_eq!(compare::<Rssig>(&two_paths(), &|_| Ok(()), &budget), None);
    assert_eq!(
        compare::<Rssig>(&two_paths(), &|_| Err(PathRejection::Revoked), &budget),
        None
    );
    assert_eq!(
        compare::<Rssig>(&expired_issuer(), &|_| Ok(()), &budget),
        None
    );
}

#[test]
fn a_builder_that_offers_candidates_in_another_order_differs() {
    // Both candidates rejected, so both are offered: the first differs.
    assert_difference(
        compare::<Reordered>(
            &two_paths(),
            &|_| Err(PathRejection::Revoked),
            &Budget::default(),
        ),
        "candidate 0 is intermediates",
    );
}

#[test]
fn a_builder_that_accepts_an_expired_intermediate_differs() {
    // webpki offers nothing (the issuer expired), the planted builder
    // offers the path and accepts it.
    assert_difference(
        compare::<AcceptsExpired>(&expired_issuer(), &|_| Ok(()), &Budget::default()),
        "where webpki offered only 0",
    );
}

#[test]
fn a_builder_that_reports_another_decisive_failure_differs() {
    assert_difference(
        compare::<OtherDecisive>(&expired_issuer(), &|_| Ok(()), &Budget::default()),
        "its decisive failure is UnknownIssuer, webpki's is Builder",
    );
}

#[test]
fn a_builder_that_reports_another_message_differs() {
    assert_difference(
        compare::<OtherReport>(&expired_issuer(), &|_| Ok(()), &Budget::default()),
        "(planted)",
    );
}

#[test]
fn a_builder_that_keeps_the_rejections_otherwise_differs() {
    let verdict = |at: usize| {
        Err(if at == 0 {
            PathRejection::Unreadable
        } else {
            PathRejection::Revoked
        })
    };
    assert_difference(
        compare::<OtherRejections>(&two_paths(), &verdict, &Budget::default()),
        "its rejections are [Revoked, Unreadable]",
    );
}

#[test]
fn a_builder_that_offers_fewer_candidates_or_accepts_otherwise_differs() {
    // rssig's check rejects the first path, which the planted builder
    // accepts: it offers one candidate where webpki offered two.
    let verdict = |at: usize| {
        if at == 0 {
            Err(PathRejection::Revoked)
        } else {
            Ok(())
        }
    };
    assert_difference(
        compare::<StopsEarly>(&two_paths(), &verdict, &Budget::default()),
        "it offers 1 candidate(s), webpki offered 2",
    );
}

#[test]
fn a_builder_that_reads_the_signer_or_a_root_otherwise_differs() {
    struct Strict;
    impl PathBuilder for Strict {
        type Signer<'a> = ();
        type Anchors<'a> = ();
        const SEARCH_WORK: usize = 0;
        fn signer<'a>(_: &'a CertificateDer<'a>) -> anyhow::Result<()> {
            anyhow::bail!("refused")
        }
        fn anchors(_: &[CertificateDer<'static>]) -> anyhow::Result<()> {
            anyhow::bail!("refused")
        }
        fn search(
            _: &(),
            _: &(),
            _: &PathRequest<'_>,
            _: &dyn Fn(&CandidatePath<'_>) -> Result<(), PathRejection>,
        ) -> Result<AcceptedPath, Box<SearchFailure>> {
            unreachable!()
        }
    }
    let inputs = two_paths();
    let signer = CertificateDer::from(inputs.signer.as_slice());
    let roots = [CertificateDer::from(inputs.roots[0].clone())];
    assert_eq!(
        panic_of(|| compare_signer::<Rssig, _>(&signer, &Webpki::signer(&signer))),
        None
    );
    assert_difference(
        panic_of(|| compare_signer::<Strict, _>(&signer, &Webpki::signer(&signer))),
        "reading the signer",
    );
    assert_difference(
        panic_of(|| compare_anchors::<Strict, _>(&roots, &Webpki::anchors(&roots))),
        "reading the anchors",
    );
    // Both failing with other text differs too.
    let junk = CertificateDer::from(&[0x05, 0x00][..]);
    assert_eq!(
        panic_of(|| compare_signer::<Rssig, _>(&junk, &Webpki::signer(&junk))),
        None
    );
    assert_difference(
        panic_of(|| compare_signer::<Strict, _>(&junk, &Webpki::signer(&junk))),
        "rssig Err(refused)",
    );
}

/// Every counter of a budget, by field.
const COUNTERS: [for<'b> fn(&'b Budget<'b>) -> &'b Counter; 12] = [
    |b| &b.cms_objects,
    |b| &b.certificate_entries,
    |b| &b.cms_bytes,
    |b| &b.certificates,
    |b| &b.signers,
    |b| &b.reports,
    |b| &b.report_certificates,
    |b| &b.decoded_bytes,
    |b| &b.hash_bytes,
    |b| &b.containers,
    |b| &b.path_work,
    |b| &b.crypto,
];

/// A search during which the caller's budget refused a charge is skipped,
/// whichever counter refused it, and nothing else skips one: under a budget
/// that refused nothing, or refused only before the search, the same
/// planted difference panics. A skip is counted.
#[test]
fn only_a_refusal_during_the_search_skips_it() {
    for counter in COUNTERS {
        let budget = Budget::default();
        let skipped = counts().skipped;
        // rssig's check is refused a charge, as it can be mid-search, and
        // rejects the path.
        let refused = |_| {
            assert!(counter(&budget).charge(usize::MAX).is_err());
            Err(PathRejection::Revoked)
        };
        assert_eq!(
            compare::<OtherReport>(&two_paths(), &refused, &budget),
            None
        );
        assert!(counts().skipped > skipped);
        // A refusal before the search does not skip the next one.
        assert_difference(
            compare::<OtherReport>(&two_paths(), &|_| Err(PathRejection::Revoked), &budget),
            "(planted)",
        );
    }
    // A budget charged but never refused is compared.
    let budget = Budget::default();
    budget.crypto.charge(1).unwrap();
    assert_difference(
        compare::<OtherReport>(&expired_issuer(), &|_| Ok(()), &budget),
        "(planted)",
    );
}

/// The second search never charges the caller's budget.
#[test]
fn the_second_search_charges_nothing_of_the_callers() {
    let budget = Budget::default();
    let inputs = two_paths();
    let signer = CertificateDer::from(inputs.signer.as_slice());
    let roots: Vec<CertificateDer<'static>> = inputs
        .roots
        .iter()
        .map(|r| CertificateDer::from(r.clone()))
        .collect();
    let candidates: Vec<CertificateDer<'static>> = inputs
        .candidates
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let request = PathRequest {
        candidates: &candidates,
        time: NOW,
        usage: forge::CODE_SIGNING,
        budget: &budget,
        algorithms: crate::crypto::ALGORITHMS,
    };
    let recording = Recording::new(&budget);
    let webpki = Webpki::search(
        &Webpki::signer(&signer).unwrap(),
        &Webpki::anchors(&roots).unwrap(),
        &request,
        &|candidate| recording.record(candidate, Ok(())),
    );
    let used: Vec<usize> = COUNTERS.iter().map(|c| c(&budget).used()).collect();
    assert!(used.iter().any(|&u| u > 0), "webpki charged nothing");
    let before = counts();
    assert_eq!(
        compare_search::<Rssig>(&signer, &roots, &request, recording, &webpki),
        Compared::Accepted
    );
    let after: Vec<usize> = COUNTERS.iter().map(|c| c(&budget).used()).collect();
    assert_eq!(used, after);
    assert!(counts().accepted > before.accepted);
}

/// The fuzzing algorithms reach past a signature that does not verify, in
/// both builders alike; the real ones stop there.
#[test]
fn accepting_any_signature_reaches_the_checks_behind_it() {
    let mut ca = Forged::ca("issuer", 2, "root", 1);
    ca.signed_by = 9;
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let chain = inputs(&leaf, &[&ca]);
    let search = |algorithms| {
        let signer = CertificateDer::from(chain.signer.as_slice());
        let roots = [CertificateDer::from(chain.roots[0].clone())];
        let candidates = [CertificateDer::from(chain.candidates[0].clone())];
        let budget = Budget::default();
        let request = PathRequest {
            candidates: &candidates,
            time: NOW,
            usage: forge::CODE_SIGNING,
            budget: &budget,
            algorithms,
        };
        Rssig::search(
            &Rssig::signer(&signer).unwrap(),
            &Rssig::anchors(&roots).unwrap(),
            &request,
            &|_| Ok(()),
        )
        .map(|_| ())
        .map_err(|failure| failure.report.message)
    };
    assert_eq!(
        search(crate::crypto::ALGORITHMS),
        Err("certificate chain validation failed: InvalidSignatureForPublicKey".into())
    );
    assert_eq!(search(crate::crypto::ANY_SIGNATURE), Ok(()));
    // And the fuzz target's entry point compares both modes without a
    // difference. This chain offers one path, so only the first verdict
    // counts; the nine-issuer chain below replays every code.
    let candidates: Vec<&[u8]> = chain.candidates.iter().map(Vec::as_slice).collect();
    let roots: Vec<&[u8]> = chain.roots.iter().map(Vec::as_slice).collect();
    use crate::harness::{PathsCompared, Signatures};
    // The issuer's signature fails with the real algorithms, so nothing is
    // offered; accepting any signature, the path is offered and the
    // verdict decides.
    for (signatures, verdicts, expected) in [
        (Signatures::Verified, &[][..], PathsCompared::Rejected),
        (Signatures::Verified, &[0], PathsCompared::Rejected),
        (Signatures::AnyAccepted, &[], PathsCompared::Accepted),
        (Signatures::AnyAccepted, &[0], PathsCompared::Accepted),
        (Signatures::AnyAccepted, &[9], PathsCompared::Accepted),
        (Signatures::AnyAccepted, &[1], PathsCompared::Rejected),
    ] {
        assert_eq!(
            crate::harness::compare_paths(
                &chain.signer,
                &candidates,
                &roots,
                NOW,
                crate::harness::Usage::CodeSigning,
                signatures,
                verdicts,
            ),
            expected,
            "{signatures:?} {verdicts:?}"
        );
    }
    // Nine issuers of one name and key, all offered while rssig's check
    // rejects them: every rejection code is replayed, each ranked, and the
    // search fails; a passing code on the last accepts it.
    let issuers: Vec<Forged> = (0..9u8)
        .map(|serial| {
            let mut ca = Forged::ca("issuer", 2, "root", 1);
            ca.serial = forge::tlv(0x02, &[serial + 1]);
            ca
        })
        .collect();
    let many = inputs(&leaf, &issuers.iter().collect::<Vec<_>>());
    let candidates: Vec<&[u8]> = many.candidates.iter().map(Vec::as_slice).collect();
    for (verdicts, expected) in [
        (&[1, 2, 3, 4, 5, 6, 7, 8][..], PathsCompared::Rejected),
        (&[8, 7, 6, 5, 4, 3, 2, 1], PathsCompared::Rejected),
        (&[1, 2, 3, 4, 5, 6, 7, 8, 9], PathsCompared::Accepted),
    ] {
        assert_eq!(
            crate::harness::compare_paths(
                &many.signer,
                &candidates,
                &roots,
                NOW,
                crate::harness::Usage::CodeSigning,
                Signatures::Verified,
                verdicts,
            ),
            expected,
            "{verdicts:?}"
        );
    }
    let candidates: Vec<&[u8]> = chain.candidates.iter().map(Vec::as_slice).collect();
    // A signer or root that does not read ends the comparison after its
    // reading.
    assert_eq!(
        crate::harness::compare_paths(
            &[0x05, 0x00],
            &candidates,
            &roots,
            NOW,
            crate::harness::Usage::ServerAuth,
            Signatures::Verified,
            &[],
        ),
        PathsCompared::Readings
    );
    assert_eq!(
        crate::harness::compare_paths(
            &chain.signer,
            &candidates,
            &[&[0x05, 0x00]],
            NOW,
            crate::harness::Usage::ClientAuth,
            Signatures::Verified,
            &[],
        ),
        PathsCompared::Readings
    );
}

/// A verdict code that carries a certificate takes the decoded one, and is
/// `Unreadable` without one; the others need none.
#[test]
fn verdict_codes_stand_for_each_rejection() {
    let der = Forged::ca("root", 1, "root", 1).der();
    let certificate = <x509_cert::Certificate as ::der::Decode>::from_der(&der).unwrap();
    let with = |code| verdict(code, Some(&certificate));
    assert_eq!(with(0), Ok(()));
    assert_eq!(with(9), Ok(()));
    assert_eq!(with(1), Err(PathRejection::Unreadable));
    assert_eq!(with(2), Err(PathRejection::AnchorWithoutRoot));
    assert_eq!(with(3), Err(PathRejection::LacksCertSign));
    assert_eq!(with(4), Err(PathRejection::Revoked));
    assert_eq!(with(5), Err(PathRejection::RevocationUnknown));
    assert!(matches!(with(6), Err(PathRejection::ExtensionDefect(c, _)) if *c == certificate));
    assert!(matches!(
        with(7),
        Err(PathRejection::IssuedAfterSigning { certificate: c, at: 1_875_000_000 }) if *c == certificate
    ));
    assert!(matches!(
        with(8),
        Err(PathRejection::ExpiredAtFraction { certificate: c, at: 1_900_000_000 }) if *c == certificate
    ));
    for code in [6, 7, 8] {
        assert_eq!(verdict(code, None), Err(PathRejection::Unreadable));
    }
}

/// The counts of this thread are its own: a comparison on another thread
/// does not move them, and one on this thread does.
#[cfg(feature = "std")]
#[test]
fn each_thread_reads_its_own_counts() {
    let before = thread_counts();
    ::std::thread::spawn(|| {
        assert_eq!(
            compare::<Rssig>(&two_paths(), &|_| Ok(()), &Budget::default()),
            None
        );
        assert!(thread_counts().accepted > 0);
    })
    .join()
    .unwrap();
    assert_eq!(thread_counts(), before);
    assert_eq!(
        compare::<Rssig>(&two_paths(), &|_| Ok(()), &Budget::default()),
        None
    );
    assert_eq!(thread_counts().accepted, before.accepted + 1);
}
