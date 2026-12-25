//! Tests of the path differential itself (PATH-T028, reversed by
//! PATH-T029): it panics on each kind of difference the second builder could
//! have from rssig's, the one production uses, it compares every search but
//! one during which the caller's budget refused a charge, and nothing else
//! skips one. Each planted builder is webpki, changed in one way.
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

/// Search `inputs` with rssig's builder, rssig's check giving `verdict(i)`
/// to the i-th candidate, then compare `B` with it under `budget`: the panic
/// message, if the differential panicked, and what it compared, if not.
fn compared<B: PathBuilder>(
    inputs: &Inputs,
    verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
    budget: &Budget,
) -> (Option<String>, Option<Compared>) {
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
        time: NOW,
        usage: forge::CODE_SIGNING,
        budget,
        algorithms: crate::crypto::ALGORITHMS,
    };
    let recording = Recording::new(budget);
    let offered = Cell::new(0);
    let first = Rssig::search(
        &Rssig::signer(&signer).unwrap(),
        &Rssig::anchors(&roots).unwrap(),
        &Rssig::candidates(&candidates, budget),
        &request,
        &|candidate| {
            let at = offered.get();
            offered.set(at + 1);
            recording.checked(candidate, || verdict(at))
        },
    );
    let compared = Cell::new(None);
    let message = panic_of(|| {
        compared.set(Some(compare_search::<B>(
            &signer,
            &roots,
            &candidates,
            &request,
            recording,
            &first,
        )));
    });
    (message, compared.get())
}

/// [`compared`]'s panic message, if the differential panicked.
fn compare<B: PathBuilder>(
    inputs: &Inputs,
    verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
    budget: &Budget,
) -> Option<String> {
    compared::<B>(inputs, verdict, budget).0
}

/// The comparisons counted so far: this thread's with `std`, so that tests
/// running beside it do not move them; without it, the process's.
fn mine() -> Counts {
    #[cfg(feature = "std")]
    return thread_counts();
    #[cfg(not(feature = "std"))]
    counts()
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

/// Declare a builder that is webpki but for `search`.
macro_rules! planted {
    ($name:ident, |$signer:ident, $anchors:ident, $candidates:ident, $request:ident, $check:ident| $search:expr) => {
        struct $name;
        impl PathBuilder for $name {
            type Signer<'a> = <Webpki as PathBuilder>::Signer<'a>;
            type Anchors<'a> = <Webpki as PathBuilder>::Anchors<'a>;
            type Candidates<'a> = <Webpki as PathBuilder>::Candidates<'a>;
            fn signer<'a>(der: &'a CertificateDer<'a>) -> anyhow::Result<Self::Signer<'a>> {
                Webpki::signer(der)
            }
            fn anchors<'a>(
                roots: &'a [CertificateDer<'static>],
            ) -> anyhow::Result<Self::Anchors<'a>> {
                Webpki::anchors(roots)
            }
            fn candidates<'a>(
                octets: &'a [CertificateDer<'a>],
                budget: &Budget<'_>,
            ) -> Self::Candidates<'a> {
                Webpki::candidates(octets, budget)
            }
            fn search(
                $signer: &Self::Signer<'_>,
                $anchors: &Self::Anchors<'_>,
                $candidates: &Self::Candidates<'_>,
                $request: &PathRequest<'_>,
                $check: &dyn Fn(&CandidatePath<'_>) -> Result<(), PathRejection>,
            ) -> Result<AcceptedPath, Box<SearchFailure>> {
                $search
            }
        }
    };
}

// Charges one signature check more than webpki's search, and otherwise is
// webpki.
planted!(ChargesMore, |signer,
                       anchors,
                       candidates,
                       request,
                       check| {
    request.budget.crypto.charge(1).unwrap();
    Webpki::search(signer, anchors, candidates, request, check)
});

// Fails where webpki would accept, and charges one signature check more.
planted!(FailsAndChargesMore, |signer,
                               anchors,
                               candidates,
                               request,
                               check| {
    request.budget.crypto.charge(1).unwrap();
    Webpki::search(signer, anchors, candidates, request, check).and_then(|_| {
        Err(Box::new(SearchFailure {
            rejections: Vec::new(),
            decisive: Decisive::UnknownIssuer,
            report: PathError::UnknownIssuer.report(),
        }))
    })
});

// Offers the candidates in reverse order.
planted!(Reordered, |signer, anchors, candidates, request, check| {
    let mut reversed = candidates.to_vec();
    reversed.reverse();
    Webpki::search(signer, anchors, &reversed.as_slice(), request, check)
});

// Judges validity 120 seconds early: it accepts an issuer that expired 100
// seconds before the search's time.
planted!(AcceptsExpired, |signer,
                          anchors,
                          candidates,
                          request,
                          check| {
    let request = PathRequest {
        time: request.time - 120,
        ..*request
    };
    Webpki::search(signer, anchors, candidates, &request, check)
});

// Reports another decisive failure.
planted!(OtherDecisive, |signer,
                         anchors,
                         candidates,
                         request,
                         check| {
    Webpki::search(signer, anchors, candidates, request, check).map_err(|mut failure| {
        failure.decisive = match failure.decisive {
            Decisive::Builder => Decisive::UnknownIssuer,
            _ => Decisive::Builder,
        };
        failure
    })
});

// Reports another message.
planted!(OtherReport, |signer,
                       anchors,
                       candidates,
                       request,
                       check| {
    Webpki::search(signer, anchors, candidates, request, check).map_err(|mut failure| {
        failure.report.message.push_str(" (planted)");
        failure
    })
});

// Reports another `details.reason` (LIB-T021): a report is compared whole,
// the details with the message.
planted!(OtherReason, |signer,
                       anchors,
                       candidates,
                       request,
                       check| {
    Webpki::search(signer, anchors, candidates, request, check).map_err(|mut failure| {
        failure
            .report
            .details
            .insert("reason".into(), "planted".into());
        failure
    })
});

// Keeps the rejections in another order.
planted!(OtherRejections, |signer,
                           anchors,
                           candidates,
                           request,
                           check| {
    Webpki::search(signer, anchors, candidates, request, check).map_err(|mut failure| {
        failure.rejections.reverse();
        failure
    })
});

// Stops after the first candidate, accepting it whatever rssig's check said.
planted!(StopsEarly, |signer, anchors, candidates, request, check| {
    Webpki::search(signer, anchors, candidates, request, &|candidate| {
        let _ = check(candidate);
        Ok(())
    })
});

// Fails where webpki would accept.
planted!(FailsInstead, |signer,
                        anchors,
                        candidates,
                        request,
                        check| {
    Webpki::search(signer, anchors, candidates, request, check).and_then(|_| {
        Err(Box::new(SearchFailure {
            rejections: Vec::new(),
            decisive: Decisive::UnknownIssuer,
            report: PathError::UnknownIssuer.report(),
        }))
    })
});

// Accepts where webpki would fail, after offering the same candidates.
planted!(AcceptsInstead, |signer,
                          anchors,
                          candidates,
                          request,
                          check| {
    Webpki::search(signer, anchors, candidates, request, check).or_else(|_| {
        Ok(AcceptedPath {
            intermediates: Vec::new(),
            anchor_roots: vec![0],
        })
    })
});

// Accepts the same path as standing for other roots.
planted!(OtherRoots, |signer, anchors, candidates, request, check| {
    Webpki::search(signer, anchors, candidates, request, check).map(|mut path| {
        path.anchor_roots.push(7);
        path
    })
});

#[test]
fn a_builder_that_ends_otherwise_differs() {
    let budget = Budget::default();
    assert_difference(
        compare::<FailsInstead>(&two_paths(), &|_| Ok(()), &budget),
        "it fails (certificate chain validation failed: no issuer chains the signer certificate to a configured trust anchor), rssig's builder accepts",
    );
    assert_difference(
        compare::<AcceptsInstead>(&expired_issuer(), &|_| Ok(()), &budget),
        "it accepts intermediates [], anchor roots [0], rssig's builder fails",
    );
    assert_difference(
        compare::<OtherRoots>(&two_paths(), &|_| Ok(()), &budget),
        "anchor roots [0, 7], rssig's builder accepts",
    );
}

#[test]
fn webpki_agrees_where_each_planted_one_differs() {
    let budget = Budget::default();
    assert_eq!(compare::<Webpki>(&two_paths(), &|_| Ok(()), &budget), None);
    assert_eq!(
        compare::<Webpki>(&two_paths(), &|_| Err(PathRejection::Revoked), &budget),
        None
    );
    assert_eq!(
        compare::<Webpki>(&expired_issuer(), &|_| Ok(()), &budget),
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
    // rssig's builder offers nothing (the issuer expired), the planted
    // builder offers the path and accepts it.
    assert_difference(
        compare::<AcceptsExpired>(&expired_issuer(), &|_| Ok(()), &Budget::default()),
        "where rssig's builder offered only 0",
    );
}

#[test]
fn a_builder_that_reports_another_decisive_failure_differs() {
    assert_difference(
        compare::<OtherDecisive>(&expired_issuer(), &|_| Ok(()), &Budget::default()),
        "its decisive failure is UnknownIssuer, rssig's builder's is Builder",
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
    // accepts: it offers one candidate where rssig's builder offered two.
    let verdict = |at: usize| {
        if at == 0 {
            Err(PathRejection::Revoked)
        } else {
            Ok(())
        }
    };
    assert_difference(
        compare::<StopsEarly>(&two_paths(), &verdict, &Budget::default()),
        "it offers 1 candidate(s), rssig's builder offered 2",
    );
}

#[test]
fn a_builder_that_reads_the_signer_or_a_root_otherwise_differs() {
    struct Strict;
    impl PathBuilder for Strict {
        type Signer<'a> = ();
        type Anchors<'a> = ();
        type Candidates<'a> = ();
        fn signer<'a>(_: &'a CertificateDer<'a>) -> anyhow::Result<()> {
            anyhow::bail!("refused")
        }
        fn anchors(_: &[CertificateDer<'static>]) -> anyhow::Result<()> {
            anyhow::bail!("refused")
        }
        fn candidates(_: &[CertificateDer<'_>], _: &Budget<'_>) {}
        fn search(
            _: &(),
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
        panic_of(|| compare_signer::<Webpki, _>(&signer, &Rssig::signer(&signer))),
        None
    );
    assert_difference(
        panic_of(|| compare_signer::<Strict, _>(&signer, &Rssig::signer(&signer))),
        "reading the signer",
    );
    assert_difference(
        panic_of(|| compare_anchors::<Strict, _>(&roots, &Rssig::anchors(&roots))),
        "reading the anchors",
    );
    // Both failing with other text differs too.
    let junk = CertificateDer::from(&[0x05, 0x00][..]);
    assert_eq!(
        panic_of(|| compare_signer::<Webpki, _>(&junk, &Rssig::signer(&junk))),
        None
    );
    assert_difference(
        panic_of(|| compare_signer::<Strict, _>(&junk, &Rssig::signer(&junk))),
        "webpki Err(refused)",
    );
    // A root being loaded: read alike, refused alike, or a difference.
    let read = crate::trust::rssig_path::read_anchor;
    let root = inputs.roots[0].as_slice();
    assert_eq!(
        panic_of(|| compare_root::<Webpki, _>(root, &read(root))),
        None
    );
    assert_eq!(
        panic_of(|| compare_root::<Webpki, _>(&[0x05, 0x00], &read(&[0x05, 0x00]))),
        None
    );
    assert_difference(
        panic_of(|| compare_root::<Strict, _>(root, &read(root))),
        "reading the root being loaded",
    );
    // Refused with another error than webpki's.
    assert_difference(
        panic_of(|| compare_root::<Webpki, ()>(&[0x05, 0x00], &Err(PathError::BadDerTime))),
        "rssig Err(a certificate has a time that is not valid), webpki Err(",
    );
    // Refused where webpki reads it.
    assert_difference(
        panic_of(|| compare_root::<Webpki, ()>(root, &Err(PathError::BadDer))),
        "rssig Err(a certificate is not valid DER), webpki Ok",
    );
}

/// Every counter of a budget, by field.
const COUNTERS: [for<'b> fn(&'b Budget<'b>) -> &'b Counter; 13] = [
    |b| &b.cms_objects,
    |b| &b.cms_bytes,
    |b| &b.certificates,
    |b| &b.reports,
    |b| &b.report_certificates,
    |b| &b.decoded_bytes,
    |b| &b.hash_bytes,
    |b| &b.containers,
    |b| &b.path_searches,
    |b| &b.path_work,
    |b| &b.name_constraint_comparisons,
    |b| &b.policy_steps,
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
        let skipped = mine().skipped;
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
        assert!(mine().skipped > skipped);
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

/// A report that differs only in a detail the message does not carry is a
/// difference too (LIB-T021): reports are compared whole.
#[test]
fn a_builder_that_reports_another_reason_differs() {
    assert_difference(
        compare::<OtherReason>(&expired_issuer(), &|_| Ok(()), &Budget::default()),
        "planted",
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
        time: NOW,
        usage: forge::CODE_SIGNING,
        budget: &budget,
        algorithms: crate::crypto::ALGORITHMS,
    };
    let recording = Recording::new(&budget);
    let first = Rssig::search(
        &Rssig::signer(&signer).unwrap(),
        &Rssig::anchors(&roots).unwrap(),
        &Rssig::candidates(&candidates, &budget),
        &request,
        &|candidate| recording.checked(candidate, || Ok(())),
    );
    let used: Vec<usize> = COUNTERS.iter().map(|c| c(&budget).used()).collect();
    assert!(
        used.iter().any(|&u| u > 0),
        "rssig's builder charged nothing"
    );
    let before = mine();
    assert_eq!(
        compare_search::<Webpki>(&signer, &roots, &candidates, &request, recording, &first),
        Compared::Accepted
    );
    let after: Vec<usize> = COUNTERS.iter().map(|c| c(&budget).used()).collect();
    assert_eq!(used, after);
    assert!(mine().accepted > before.accepted);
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
            time: NOW,
            usage: forge::CODE_SIGNING,
            budget: &budget,
            algorithms,
        };
        Rssig::search(
            &Rssig::signer(&signer).unwrap(),
            &Rssig::anchors(&roots).unwrap(),
            &Rssig::candidates(&candidates, &budget),
            &request,
            &|_| Ok(()),
        )
        .map(|_| ())
        .map_err(|failure| failure.report.message)
    };
    assert_eq!(
        search(crate::crypto::ALGORITHMS),
        Err("certificate chain validation failed: a certificate's signature does not verify under its issuer's public key".into())
    );
    assert_eq!(search(crate::crypto::ANY_SIGNATURE), Ok(()));
    // And the fuzz target's entry point compares both modes without a
    // difference. This chain offers one path, so only the first verdict
    // counts; the eleven-issuer chain below replays every code.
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
        (Signatures::AnyAccepted, &[11], PathsCompared::Accepted),
        (Signatures::AnyAccepted, &[10], PathsCompared::Rejected),
        (Signatures::AnyAccepted, &[9], PathsCompared::Rejected),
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
    // Eleven issuers of one name and key, all offered while rssig's check
    // rejects them: every rejection code is replayed, each ranked, and the
    // search fails; a passing code on the last accepts it.
    let issuers: Vec<Forged> = (0..11u8)
        .map(|serial| {
            let mut ca = Forged::ca("issuer", 2, "root", 1);
            ca.serial = forge::tlv(0x02, &[serial + 1]);
            ca
        })
        .collect();
    let many = inputs(&leaf, &issuers.iter().collect::<Vec<_>>());
    let candidates: Vec<&[u8]> = many.candidates.iter().map(Vec::as_slice).collect();
    for (verdicts, expected) in [
        (&[1, 2, 3, 4, 5, 6, 7, 8, 10][..], PathsCompared::Rejected),
        (&[10, 8, 7, 6, 5, 4, 3, 2, 1], PathsCompared::Rejected),
        (
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            PathsCompared::Accepted,
        ),
        (&[9, 1, 2, 3, 4, 5, 6, 7, 8, 10], PathsCompared::Rejected),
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
    let certificate = crate::report::DecodedCertificate::decode(&der).unwrap();
    let with = |code| verdict(code, Some(&certificate));
    assert_eq!(with(0), Ok(()));
    assert_eq!(with(11), Ok(()));
    assert_eq!(
        with(9),
        Err(PathRejection::Policy(
            crate::trust::policy::PolicyFailure::NoValidPolicy,
            None
        ))
    );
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
    assert!(matches!(with(10), Err(PathRejection::ChainCarriesEku(c)) if *c == certificate));
    for code in [6, 7, 8, 10] {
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
            compare::<Webpki>(&two_paths(), &|_| Ok(()), &Budget::default()),
            None
        );
        assert!(thread_counts().accepted > 0);
    })
    .join()
    .unwrap();
    assert_eq!(thread_counts(), before);
    assert_eq!(
        compare::<Webpki>(&two_paths(), &|_| Ok(()), &Budget::default()),
        None
    );
    assert_eq!(thread_counts().accepted, before.accepted + 1);
}

/// The differential compares what each builder charged itself (PATH-T029):
/// one more signature check differs, while what rssig's check charges during
/// the search, signature checks and hashed octets included, is set apart.
#[test]
fn a_builder_that_charges_otherwise_differs() {
    assert_difference(
        compare::<ChargesMore>(&two_paths(), &|_| Ok(()), &Budget::default()),
        "it charges 3 signature check(s) and 472 hashed octet(s), rssig's builder 2 and 472",
    );
    // A builder that ends otherwise and charges otherwise is reported for
    // how it ends.
    assert_difference(
        compare::<FailsAndChargesMore>(&two_paths(), &|_| Ok(()), &Budget::default()),
        "it fails (certificate chain validation failed: no issuer chains the signer certificate to a configured trust anchor), rssig's builder accepts",
    );
    let budget = Budget::default();
    let charging = |_| {
        budget.crypto.charge(3).unwrap();
        budget.hash_bytes.charge(1_000).unwrap();
        Err(PathRejection::Revoked)
    };
    // Compared, not skipped: the charges were set apart, not refused.
    assert_eq!(
        compared::<Webpki>(&two_paths(), &charging, &budget),
        (None, Some(Compared::Rejected))
    );
}

/// A recording made under another budget than the search's cannot set apart
/// what rssig's check charged, so comparing with it panics at once.
#[test]
fn a_recording_under_another_budget_is_refused() {
    let inputs = two_paths();
    let signer = CertificateDer::from(inputs.signer.as_slice());
    let roots = [CertificateDer::from(inputs.roots[0].clone())];
    let candidates: Vec<CertificateDer<'static>> = inputs
        .candidates
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let (budget, other) = (Budget::default(), Budget::default());
    let request = PathRequest {
        time: NOW,
        usage: forge::CODE_SIGNING,
        budget: &budget,
        algorithms: crate::crypto::ALGORITHMS,
    };
    let recording = Recording::new(&other);
    let first = Rssig::search(
        &Rssig::signer(&signer).unwrap(),
        &Rssig::anchors(&roots).unwrap(),
        &Rssig::candidates(&candidates, &budget),
        &request,
        &|candidate| recording.checked(candidate, || Ok(())),
    );
    let message = panic_of(|| {
        compare_search::<Webpki>(&signer, &roots, &candidates, &request, recording, &first);
    })
    .unwrap();
    assert!(message.contains("another budget"), "{message}");
}

/// A critical certificatePolicies holding one policy, 1.2.3: the predicted
/// difference (PATH-027), which rssig's builder reads and webpki 0.103.16
/// does not.
fn critical_policies() -> Vec<u8> {
    forge::extension(
        &forge::id_ce(32),
        true,
        &forge::seq(&[forge::seq(&[forge::tlv(0x06, &[0x2a, 0x03])])]),
    )
}

/// Which certificates have a predicted difference: one with a critical
/// policy extension, as a signer or a CA, has PATH-027's; one without, or
/// with the extension not critical, has none.
#[test]
fn a_critical_policy_extension_is_the_predicted_difference() {
    let not_critical = forge::extension(
        &forge::id_ce(32),
        false,
        &forge::seq(&[forge::seq(&[forge::tlv(0x06, &[0x2a, 0x03])])]),
    );
    for (certificate, expected) in [
        (
            Forged::leaf("publisher", 3, "issuer", 2).with(critical_policies()),
            Some(PredictedDifference::CriticalPolicyExtension),
        ),
        (
            Forged::ca("issuer", 2, "root", 1).with(critical_policies()),
            Some(PredictedDifference::CriticalPolicyExtension),
        ),
        (Forged::leaf("publisher", 3, "issuer", 2), None),
        (Forged::ca("issuer", 2, "root", 1), None),
        (Forged::ca("issuer", 2, "root", 1).with(not_critical), None),
    ] {
        assert_eq!(PredictedDifference::of(&certificate.der()), expected);
    }
}

/// PATH-045: a unique identifier is the predicted difference of its own name,
/// where rssig reads the certificate and where it refuses the field, and
/// beside a critical policy extension, which webpki does not come to. One out
/// of order is refused alike, so it is none.
#[test]
fn a_unique_identifier_is_a_predicted_difference() {
    let unique = Some(PredictedDifference::UniqueIdentifier);
    for (field, expected) in [
        (forge::tlv(0x81, &[0, 1]), unique),
        (forge::tlv(0x82, &[0, 1]), unique),
        (forge::tlv(0x81, &[1, 1]), unique),
        (
            [forge::tlv(0x82, &[0, 1]), forge::tlv(0x81, &[0, 1])].concat(),
            None,
        ),
        (forge::tlv(0x84, &[0, 1]), None),
    ] {
        for certificate in [
            Forged::leaf("publisher", 3, "issuer", 2),
            Forged::ca("issuer", 2, "root", 1),
            Forged::ca("issuer", 2, "root", 1).with(critical_policies()),
        ] {
            let mut certificate = certificate;
            certificate.after_spki = field.clone();
            assert_eq!(
                PredictedDifference::of(&certificate.der()),
                expected,
                "{field:02x?}"
            );
        }
    }
}

/// PATH-045: webpki must refuse a root that carries a unique identifier as
/// predicted, as it is loaded and before a search; and the search under it is
/// compared with rssig's builder itself, webpki having the root without the
/// field, so that a planted difference panics there.
#[test]
fn a_root_with_a_unique_identifier_is_refused_as_predicted_and_searched_without_it() {
    let mut root = Forged::ca("root", 1, "root", 1);
    root.after_spki = [forge::tlv(0x81, &[0, 1]), forge::tlv(0x82, &[0, 1])].concat();
    let der = root.der();
    let read = super::super::rssig_path::read_anchor(&der);
    assert!(read.is_ok());
    assert_eq!(panic_of(|| compare_root::<Webpki, _>(&der, &read)), None);
    assert_difference(
        panic_of(|| compare_root::<Rssig, _>(&der, &read)),
        "reading the root being loaded",
    );
    let roots = [CertificateDer::from(der)];
    let first = Rssig::anchors(&roots);
    assert_eq!(
        panic_of(|| compare_anchors::<Webpki, _>(&roots, &first)),
        None
    );
    assert_difference(
        panic_of(|| compare_anchors::<Rssig, _>(&roots, &first)),
        "reading the anchors, one with a unique identifier",
    );
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let mut other = ca.clone();
    other.serial = forge::tlv(0x02, &[78]);
    let mut chain = inputs(&leaf, &[&ca, &other]);
    chain.roots = vec![roots[0].to_vec()];
    assert_eq!(
        compared::<Webpki>(&chain, &|_| Ok(()), &Budget::default()),
        (None, Some(Compared::Accepted))
    );
    assert_difference(
        compare::<Reordered>(&chain, &|_| Err(PathRejection::Revoked), &Budget::default()),
        "candidate 0 is",
    );
}

/// PATH-045: the stand-in webpki searches under is the root without the
/// fields and nothing else, whatever length form its elements take.
#[test]
fn a_root_stands_without_its_unique_identifiers_alone() {
    use super::super::rssig_path::webpki_roots;
    for value in [0, 100, 200, 300] {
        let mut root = Forged::ca("root", 1, "root", 1).with(forge::extension(
            &[0x2a, 0x03],
            false,
            &forge::tlv(0x04, &alloc::vec![7; value]),
        ));
        let plain = [CertificateDer::from(root.der())];
        assert!(matches!(
            webpki_roots(&plain),
            alloc::borrow::Cow::Borrowed(_)
        ));
        root.after_spki = [
            forge::tlv(0x81, &[0, 1]),
            forge::tlv(0x82, &alloc::vec![0; 200]),
        ]
        .concat();
        let unique = [plain[0].clone(), CertificateDer::from(root.der())];
        let stand_ins = webpki_roots(&unique);
        assert_eq!(stand_ins[0], plain[0]);
        let parts = |der: &[u8]| -> Vec<Vec<u8>> {
            let outer = crate::der::one(der, 0x30).unwrap().children().unwrap();
            outer.iter().map(|part| part.full.to_vec()).collect()
        };
        let (stand_in, plain) = (parts(&stand_ins[1]), parts(&plain[0]));
        assert_eq!(stand_in[..2], plain[..2], "{value}");
        assert_eq!(stand_in[2], parts(&unique[1])[2], "{value}");
    }
}

/// Every id-ce extension, critical, on a signer and on a CA, and a sample
/// outside id-ce: only the four policy extensions (PATH-027) give a
/// predicted difference; any other fails or reads alike in both readings.
/// `PredictedDifference::kind` types a difference by webpki's error alone,
/// which holds only while this does: a rule that lets another critical
/// extension through fails here, and must add its own variant.
#[test]
fn only_the_policy_extensions_have_the_predicted_difference() {
    let value = forge::seq(&[forge::seq(&[forge::tlv(0x06, &[0x2a, 0x03])])]);
    let mut extensions: Vec<(Vec<u8>, bool)> = (0..=255u8)
        .map(|last| {
            (
                forge::id_ce(last).to_vec(),
                [32, 33, 36, 54].contains(&last),
            )
        })
        .collect();
    // Outside id-ce: 1.2.3.4; 2.5.29.32.0, longer than an id-ce arc;
    // 1.3.6.1.4.1.311.21.10, Microsoft's application policies; and
    // 1.3.6.1.5.5.7.1.1, authorityInfoAccess.
    for oid in [
        &[0x2a, 0x03, 0x04][..],
        &[0x55, 0x1d, 0x20, 0x00],
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x15, 0x0a],
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01],
    ] {
        extensions.push((oid.to_vec(), false));
    }
    for (oid, policy) in extensions {
        let extension = forge::extension(&oid, true, &value);
        let expected = policy.then_some(PredictedDifference::CriticalPolicyExtension);
        for certificate in [
            Forged::leaf("publisher", 3, "issuer", 2).with(extension.clone()),
            Forged::ca("issuer", 2, "root", 1).with(extension.clone()),
        ] {
            assert_eq!(
                PredictedDifference::of(&certificate.der()),
                expected,
                "{oid:02x?}"
            );
        }
    }
}

/// A difference is typed by webpki's reading: one where webpki fails on a
/// critical extension it does not know is PATH-027's, and any other
/// difference, of a kind no variant names, panics instead of taking that
/// label.
#[test]
fn a_difference_of_no_known_kind_panics() {
    let named = || String::from("certificate");
    assert_eq!(PredictedDifference::kind(false, Ok(()), named), None);
    assert_eq!(
        PredictedDifference::kind(false, Err(PathError::BadDer), named),
        None
    );
    assert_eq!(
        PredictedDifference::kind(true, Err(PathError::UnsupportedCriticalExtension), named),
        Some(PredictedDifference::CriticalPolicyExtension)
    );
    for webpki in [Ok(()), Err(PathError::BadDer)] {
        assert_difference(
            panic_of(|| {
                PredictedDifference::kind(true, webpki.clone(), named);
            }),
            "a predicted difference of no known kind",
        );
    }
}

/// PATH-027: a search that reads an intermediate with a critical policy
/// extension is compared with the prediction, rssig's builder with its
/// predicted differences undone, and counted as predicted: webpki as it is
/// matches it, whether rssig's builder accepted through that intermediate or
/// not. Only a search rssig's builder accepted counts as a predicted
/// accepted search, which the harnesses' gates on an accepted search read.
#[test]
#[cfg_attr(not(feature = "std"), allow(unused_variables))]
fn an_intermediate_with_a_predicted_difference_is_compared_with_the_prediction() {
    let different = Forged::ca("issuer", 2, "root", 1).with(critical_policies());
    let mut plain = Forged::ca("issuer", 2, "root", 1);
    plain.serial = forge::tlv(0x02, &[77]);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    for issuers in [
        vec![&different],
        vec![&different, &plain],
        vec![&plain, &different],
    ] {
        let chain = inputs(&leaf, &issuers);
        for (verdict, accepts) in [
            (
                &(|_| Ok(())) as &dyn Fn(usize) -> Result<(), PathRejection>,
                true,
            ),
            (&|_| Err(PathRejection::Revoked), false),
        ] {
            let before = mine();
            assert_eq!(
                compared::<Webpki>(&chain, verdict, &Budget::default()),
                (None, Some(Compared::Predicted))
            );
            let after = mine();
            assert!(after.predicted > before.predicted);
            // This thread's counts alone: without `std` they are the
            // process's, which tests beside this one move.
            #[cfg(feature = "std")]
            {
                assert_eq!(after.predicted, before.predicted + 1);
                assert_eq!(
                    after.predicted_accepted,
                    before.predicted_accepted + usize::from(accepts)
                );
                assert_eq!(
                    (after.accepted, after.rejected),
                    (before.accepted, before.rejected)
                );
            }
        }
    }
    // A search without a certificate with a predicted difference is compared
    // with rssig's builder itself, as before.
    assert_eq!(
        compared::<Webpki>(&inputs(&leaf, &[&plain]), &|_| Ok(()), &Budget::default()),
        (None, Some(Compared::Accepted))
    );
}

/// An unpredicted difference still panics where a certificate has a
/// predicted difference: rssig's own builder in webpki's place reads the
/// intermediate with one, and a planted builder offers the candidates in
/// another order.
#[test]
fn an_unpredicted_difference_beside_a_predicted_one_panics() {
    let different = Forged::ca("issuer", 2, "root", 1).with(critical_policies());
    let mut plain = Forged::ca("issuer", 2, "root", 1);
    plain.serial = forge::tlv(0x02, &[77]);
    let mut other = plain.clone();
    other.serial = forge::tlv(0x02, &[78]);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    // Predicted: webpki refuses the intermediate (UnsupportedCriticalExtension)
    // and offers nothing; rssig's builder offers the path through it, which
    // the check accepts or rejects.
    assert_difference(
        compare::<Rssig>(
            &inputs(&leaf, &[&different]),
            &|_| Err(PathRejection::Revoked),
            &Budget::default(),
        ),
        "it offers candidate 0",
    );
    // Reordered: the prediction offers `plain` first, the planted builder
    // `other`.
    assert_difference(
        compare::<Reordered>(
            &inputs(&leaf, &[&different, &plain, &other]),
            &|_| Err(PathRejection::Revoked),
            &Budget::default(),
        ),
        "candidate 0 is",
    );
    // One more signature check than predicted.
    assert_difference(
        compare::<ChargesMore>(
            &inputs(&leaf, &[&different, &plain]),
            &|_| Ok(()),
            &Budget::default(),
        ),
        "it charges 3 signature check(s) and 472 hashed octet(s), rssig's builder with its \
         predicted differences undone (PATH-022, PATH-023, PATH-027, PATH-036, PATH-037, PATH-039, \
         PATH-044, PATH-045) 2 and 472",
    );
}

/// A signer with a critical policy extension: webpki must refuse to read it
/// exactly as predicted, and there is no search to compare.
#[test]
fn a_signer_with_a_predicted_difference_is_predicted_unreadable() {
    let leaf = Forged::leaf("publisher", 3, "issuer", 2).with(critical_policies());
    let der = CertificateDer::from(leaf.der());
    let first = Rssig::signer(&der);
    assert!(first.is_ok());
    assert_eq!(panic_of(|| compare_signer::<Webpki, _>(&der, &first)), None);
    assert_difference(
        panic_of(|| compare_signer::<Rssig, _>(&der, &first)),
        "reading the signer, which has a predicted difference (CriticalPolicyExtension)",
    );
    #[cfg(feature = "std")]
    let before = mine();
    assert_eq!(
        compared::<Webpki>(
            &inputs(&leaf, &[&Forged::ca("issuer", 2, "root", 1)]),
            &|_| Ok(()),
            &Budget::default()
        ),
        (None, Some(Compared::Predicted))
    );
    // No search was compared, so none is counted as predicted: the signer is,
    // and, as rssig's builder accepted, as an accepted one.
    #[cfg(feature = "std")]
    {
        assert_eq!(mine().predicted, before.predicted);
        assert_eq!(mine().predicted_accepted, before.predicted_accepted);
        assert_eq!(mine().predicted_signers, before.predicted_signers + 1);
        assert_eq!(
            mine().predicted_signers_accepted,
            before.predicted_signers_accepted + 1
        );
    }
    // A search rssig's builder rejected counts the signer, not as accepted.
    #[cfg(feature = "std")]
    let before = mine();
    assert_eq!(
        compared::<Webpki>(
            &inputs(&leaf, &[&Forged::ca("issuer", 2, "root", 1)]),
            &|_| Err(PathRejection::Revoked),
            &Budget::default()
        ),
        (None, Some(Compared::Predicted))
    );
    #[cfg(feature = "std")]
    {
        assert_eq!(mine().predicted_signers, before.predicted_signers + 1);
        assert_eq!(
            mine().predicted_signers_accepted,
            before.predicted_signers_accepted
        );
    }
}

/// A fuzz finding (`compare_paths`): a certificate with a critical policy
/// extension and, after it, one that does not read has the predicted
/// difference too. rssig's builder reads past the policy extension and
/// fails on the later one (`BadDer`); webpki fails on the first
/// (`UnsupportedCriticalExtension`).
/// The prediction is what decides, as a signer and as a candidate.
#[test]
fn a_certificate_with_a_predicted_difference_that_also_fails_later_is_predicted() {
    let malformed_bc = forge::extension(&forge::id_ce(19), true, &[0x30, 0x00, 0x05, 0x00]);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2)
        .with(critical_policies())
        .with(malformed_bc.clone());
    let der = CertificateDer::from(leaf.der());
    let first = Rssig::signer(&der);
    assert!(first.is_err());
    assert_eq!(panic_of(|| compare_signer::<Webpki, _>(&der, &first)), None);
    let mut ca = Forged::ca("issuer", 2, "root", 1).with(critical_policies());
    ca.extensions = Some(vec![critical_policies(), malformed_bc]);
    let chain = inputs(&Forged::leaf("publisher", 3, "issuer", 2), &[&ca]);
    assert_eq!(
        compared::<Webpki>(&chain, &|_| Ok(()), &Budget::default()),
        (None, Some(Compared::Predicted))
    );
}

/// PATH-T044: where a `required_eku_not_found` report lists a purpose that is
/// no OID, webpki is predicted to report the arcs its decoder read, with no
/// `hex`; a purpose that is an OID is the same `oid` on both sides.
#[test]
fn a_malformed_purpose_is_predicted_as_webpki_decodes_it() {
    let predicted_report = |report: &serde_json::Value| {
        PredictedDifference::predicted_report(report, &serde_json::Value::Null)
    };
    let report = |ekus: serde_json::Value, listed: &str| {
        let message = alloc::format!(
            "certificate chain validation failed: a certificate's extKeyUsage does not \
             list the required purpose 1.3.6.1.5.5.7.3.3 (it lists {listed})"
        );
        serde_json::json!({
            "code": "invalid_eku",
            "message": message,
            "detail": message,
            "details": {"failure": "required_eku_not_found", "present_ekus": ekus},
        })
    };
    let (kind, predicted) = predicted_report(&report(
        serde_json::json!([
            {"oid": "1.3.6.1.5.5.7.3.1", "hex": "2b06010505070301"},
            {"hex": "2b0601050507030381"},
            {"hex": "2b0601050507038005"},
            {"hex": "81"},
        ]),
        "1.3.6.1.5.5.7.3.1, (not an OID), (not an OID), (not an OID)",
    ));
    assert_eq!(kind, Some(PredictedDifference::MalformedExtKeyUsagePurpose));
    // webpki reads the open arc dropped and the 0x80 octet as padding; the
    // octets 81 complete no arc.
    assert_eq!(
        predicted,
        report(
            serde_json::json!([
                {"oid": "1.3.6.1.5.5.7.3.1"},
                {"oid": "1.3.6.1.5.5.7.3.3"},
                {"oid": "1.3.6.1.5.5.7.3.5"},
                {},
            ]),
            "1.3.6.1.5.5.7.3.1, 1.3.6.1.5.5.7.3.3, 1.3.6.1.5.5.7.3.5, (not an OID)"
        )
    );
    // An arc past 56 bits is exact for rssig and its low 56 bits for webpki.
    let (kind, predicted) = predicted_report(&report(
        serde_json::json!([{
            "oid": "1.3.72057594037927936",
            "hex": "2b818080808080808000",
        }]),
        "1.3.72057594037927936",
    ));
    assert_eq!(kind, Some(PredictedDifference::MalformedExtKeyUsagePurpose));
    assert_eq!(
        predicted,
        report(serde_json::json!([{"oid": "1.3.0"}]), "1.3.0")
    );
    // Purposes that are all OIDs of up to 56 bits have no difference but
    // `hex`: rssig's `oid` is what webpki's is compared with.
    let (kind, predicted) = predicted_report(&report(
        serde_json::json!([{"oid": "1.3.6.1.5.5.7.3.1", "hex": "2b06010505070301"}]),
        "1.3.6.1.5.5.7.3.1",
    ));
    assert_eq!(kind, None);
    assert_eq!(
        predicted,
        report(
            serde_json::json!([{"oid": "1.3.6.1.5.5.7.3.1"}]),
            "1.3.6.1.5.5.7.3.1"
        )
    );
    // A report with no purpose, and another failure, are as they are.
    let none = report(serde_json::json!([]), "nothing");
    assert_eq!(
        PredictedDifference::predicted_report(&none, &serde_json::Value::Null),
        (None, none.clone())
    );
    let other = serde_json::json!({"details": {"failure": "invalid_signature"}});
    assert_eq!(
        PredictedDifference::predicted_report(&other, &serde_json::Value::Null),
        (None, other.clone())
    );
}

/// PATH-026 (LIMIT-T053): a purpose rssig's report gives by its length is
/// taken as webpki's report has it, the purposes beside it are not, and the
/// count of those left out stays.
#[test]
fn a_long_purpose_is_taken_from_webpkis_report_and_its_neighbours_are_not() {
    let report = |ekus: serde_json::Value, listed: &str| {
        let message = alloc::format!("a certificate (it lists {listed} and 2 more)");
        serde_json::json!({
            "message": message,
            "details": {
                "failure": "required_eku_not_found",
                "present_ekus": ekus,
                "present_ekus_omitted": 2,
            },
        })
    };
    let ours = report(
        serde_json::json!([{"length": 65, "sha256": "00"}, {"oid": "1.2.3", "hex": "2a03"}]),
        "a purpose of 65 octets, 1.2.3",
    );
    let theirs = report(
        serde_json::json!([{"oid": "1.2.4"}, {"oid": "1.2.5"}]),
        "1.2.4, 1.2.5",
    );
    let expected = report(
        serde_json::json!([{"oid": "1.2.4"}, {"oid": "1.2.3"}]),
        "1.2.4, 1.2.3",
    );
    assert_eq!(
        PredictedDifference::predicted_report(&ours, &theirs),
        (None, expected)
    );
}

/// PATH-T044: an `oid` that is not the exact reading of its `hex` is a
/// difference the prediction does not hide: a report that names the open-arc
/// purpose as the OID webpki's decoder reads panics.
#[test]
#[should_panic(expected = "not as its exact reading")]
fn an_oid_that_is_not_the_exact_reading_of_its_octets_is_not_predicted() {
    let message = "certificate chain validation failed: a certificate's extKeyUsage does not \
                   list the required purpose 1.3.6.1.5.5.7.3.3 (it lists 1.3.6.1.5.5.7.3.3)";
    let predicted =
        |report| PredictedDifference::predicted_report(report, &serde_json::Value::Null);
    predicted(&serde_json::json!({
        "message": message,
        "details": {
            "failure": "required_eku_not_found",
            "present_ekus": [{"oid": "1.3.6.1.5.5.7.3.3", "hex": "2b0601050507030381"}],
        },
    }));
}

/// PATH-T044: a message that does not end as the report's purposes say, or a
/// report with no message, is a difference the prediction does not hide.
#[test]
fn a_report_whose_message_does_not_list_its_purposes_is_not_predicted() {
    let report = |message: serde_json::Value| {
        serde_json::json!({
            "message": message,
            "details": {
                "failure": "required_eku_not_found",
                "present_ekus": [{"oid": "1.3.6.1.5.5.7.3.1", "hex": "2b06010505070301"}],
            },
        })
    };
    let panics = |report: serde_json::Value, expected: &str| {
        let error = std::panic::catch_unwind(|| {
            PredictedDifference::predicted_report(&report, &serde_json::Value::Null)
        })
        .expect_err("the prediction must panic");
        let text = error
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| error.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default();
        assert!(text.contains(expected), "{text}");
    };
    panics(
        report(serde_json::json!("it lists 9")),
        "does not end as expected",
    );
    panics(
        {
            let mut no_message = report(serde_json::json!(""));
            no_message.as_object_mut().unwrap().remove("message");
            no_message
        },
        "the report has no message",
    );
}

/// PATH-039 (PATH-T032): a search whose signer or candidate meets the
/// key-identifier rule of rssig's search, which webpki 0.103.16 does not
/// have, is compared with the prediction, which takes no such rule, and
/// counted as predicted: webpki as it is matches it, and rssig's own builder
/// in webpki's place, which keeps the rule, does not. A self-issued signer
/// without an authorityKeyIdentifier meets it too; a root without either
/// identifier, and a candidate that cannot issue, meet none.
#[test]
fn a_key_identifier_rule_webpki_lacks_is_compared_with_the_prediction() {
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let without = |cert: &Forged, id_ce: u8| {
        let mut cert = cert.clone();
        let oid = forge::tlv(0x06, &forge::id_ce(id_ce));
        cert.extensions
            .as_mut()
            .unwrap()
            .retain(|extension| extension[2..2 + oid.len()] != oid[..]);
        cert
    };
    let inputs = |signer: &Forged, candidate: &Forged, root: &Forged| Inputs {
        signer: signer.der(),
        candidates: vec![candidate.der()],
        roots: vec![root.der()],
    };
    let empty = without(&leaf, 35).with(forge::extension(&forge::id_ce(35), false, &[0x30, 0x00]));
    // Self-issued is no exemption (PATH-039).
    let mut self_issued = without(&leaf, 35);
    self_issued.subject = forge::name("issuer");
    for (inputs, kind) in [
        (
            inputs(&without(&leaf, 35), &ca, &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
        (
            inputs(&empty, &ca, &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
        (
            inputs(&leaf, &without(&ca, 35), &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
        (
            inputs(&leaf, &without(&ca, 14), &root),
            PredictedDifference::MissingSubjectKeyIdentifier,
        ),
        (
            inputs(&self_issued, &ca, &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
    ] {
        let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
        let roots = [CertificateDer::from(inputs.roots[0].clone())];
        let found = PredictedDifference::of_search(&inputs.signer, &candidates, &roots);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].1, kind);
        #[cfg(feature = "std")]
        let before = mine();
        assert_eq!(
            compared::<Webpki>(&inputs, &|_| Ok(()), &Budget::default()),
            (None, Some(Compared::Predicted)),
            "{kind:?}"
        );
        #[cfg(feature = "std")]
        {
            assert_eq!(mine().predicted, before.predicted + 1);
            assert_eq!(mine().predicted_accepted, before.predicted_accepted);
        }
        // The prediction is webpki's acceptance, not rssig's rejection.
        assert!(
            compare::<Rssig>(&inputs, &|_| Ok(()), &Budget::default()).is_some(),
            "{kind:?}"
        );
    }
    // A root with neither identifier (PATH-011) has no predicted difference:
    // rssig's builder is compared itself, and accepts with webpki.
    let bare_root = without(&without(&root, 35), 14);
    // Nor does a candidate that cannot issue: an end-entity certificate with
    // neither identifier, which fails as an issuer before the rule, the
    // signer's own copy among them.
    let other_signer = without(&Forged::leaf("other signer", 8, "issuer", 2), 35);
    let beside = Inputs {
        signer: leaf.der(),
        candidates: vec![other_signer.der(), leaf.der(), ca.der()],
        roots: vec![root.der()],
    };
    for inputs in [inputs(&leaf, &ca, &bare_root), beside] {
        let candidates: Vec<CertificateDer<'_>> = inputs
            .candidates
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let roots = [CertificateDer::from(inputs.roots[0].clone())];
        assert!(PredictedDifference::of_search(&inputs.signer, &candidates, &roots).is_empty());
        assert_eq!(
            compared::<Webpki>(&inputs, &|_| Ok(()), &Budget::default()),
            (None, Some(Compared::Accepted))
        );
    }
}

/// PATH-044: a search with a candidate that does not read is compared with
/// the prediction, which counts it at every step as webpki 0.103.16 does, and
/// counted as predicted, whether it is named or on no path: webpki as it is
/// matches it, and rssig's own builder in webpki's place does not where the
/// two end otherwise.
#[test]
fn a_candidate_that_does_not_read_is_compared_with_the_prediction() {
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let unread = |subject: &str| {
        let mut ca = Forged::ca(subject, 4, "root", 1);
        ca.trailing = vec![0x05, 0x00];
        ca
    };
    let (off, named) = (unread("dangling"), unread("issuer"));
    for (issuers, expected, differs) in [
        (vec![&off], Compared::Predicted, true),
        (vec![&named], Compared::Predicted, false),
        (vec![&off, &ca], Compared::Predicted, false),
        (vec![&ca], Compared::Accepted, false),
    ] {
        let chain = inputs(&leaf, &issuers);
        let candidates: Vec<CertificateDer<'_>> = chain
            .candidates
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let roots = [CertificateDer::from(chain.roots[0].clone())];
        let found: Vec<_> = PredictedDifference::of_search(&chain.signer, &candidates, &roots)
            .into_iter()
            .map(|(_, kind)| kind)
            .collect();
        let predicted = expected == Compared::Predicted;
        let kinds: &[_] = if predicted {
            &[PredictedDifference::UnreadCandidate]
        } else {
            &[]
        };
        assert_eq!(found, kinds);
        assert_eq!(
            compared::<Webpki>(&chain, &|_| Ok(()), &Budget::default()),
            (None, Some(expected))
        );
        let ours = compare::<Rssig>(&chain, &|_| Ok(()), &Budget::default());
        if differs {
            assert_difference(ours, "its decisive failure is UnknownIssuer");
        } else {
            assert_eq!(ours, None);
        }
    }
}

/// PATH-044, PATH-045: a candidate whose unique identifier is malformed reads
/// in neither builder, for two reasons, and is blamed by rssig only where it
/// is named: webpki matches the prediction in both places.
#[test]
fn a_candidate_with_a_malformed_unique_identifier_is_compared_with_the_prediction() {
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let ca = Forged::ca("issuer", 2, "root", 1);
    for subject in ["dangling", "issuer"] {
        let mut malformed = Forged::ca(subject, 4, "root", 1);
        malformed.after_spki = forge::tlv(0x81, &[1, 1]);
        for issuers in [vec![&malformed], vec![&malformed, &ca]] {
            let chain = inputs(&leaf, &issuers);
            let candidates = [CertificateDer::from(chain.candidates[0].as_slice())];
            let roots = [CertificateDer::from(chain.roots[0].clone())];
            let found: Vec<_> = PredictedDifference::of_search(&chain.signer, &candidates, &roots)
                .into_iter()
                .map(|(_, kind)| kind)
                .collect();
            assert_eq!(
                found,
                [
                    PredictedDifference::UniqueIdentifier,
                    PredictedDifference::UnreadCandidate
                ]
            );
            assert_eq!(
                compared::<Webpki>(&chain, &|_| Ok(()), &Budget::default()),
                (None, Some(Compared::Predicted)),
                "{subject}"
            );
        }
    }
}

/// PATH-023, PATH-036 (PATH-T033): a search in which the signer, a candidate
/// or a root meets one of rssig's name-constraint rules that webpki 0.103.16
/// does not have is compared with the prediction, which reads it as webpki
/// does, and counted as predicted: webpki as it is matches it, and rssig's
/// own builder in webpki's place, which keeps the rule, does not. Each
/// certificate's kind is the rule it meets, and a certificate meeting none
/// has none.
#[test]
fn a_name_constraint_rule_webpki_lacks_is_compared_with_the_prediction() {
    let dns = forge::dns;
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let named = leaf.clone().with(forge::san(&[dns("a.example.com")]));
    let constrained =
        |cert: &Forged, permitted: Option<&[Vec<u8>]>, excluded: Option<&[Vec<u8>]>| {
            cert.clone()
                .with(forge::name_constraints(permitted, excluded))
        };
    let with_root = |signer: &Forged, candidate: &Forged, root: &Forged| Inputs {
        signer: signer.der(),
        candidates: vec![candidate.der()],
        roots: vec![root.der()],
    };
    let leading = [dns(".example.com")];
    for (inputs, kind) in [
        (
            with_root(&leaf, &ca, &constrained(&root, Some(&[]), None)),
            PredictedDifference::EmptyNameConstraints,
        ),
        (
            with_root(&leaf, &constrained(&ca, None, None), &root),
            PredictedDifference::EmptyNameConstraints,
        ),
        (
            with_root(&named, &ca, &constrained(&root, Some(&leading), None)),
            PredictedDifference::LeadingPeriodDnsConstraint,
        ),
        (
            with_root(&named, &constrained(&ca, None, Some(&leading)), &root),
            PredictedDifference::LeadingPeriodDnsConstraint,
        ),
        (
            with_root(
                &constrained(&leaf, Some(&[dns("example.com")]), None),
                &ca,
                &root,
            ),
            PredictedDifference::SignerNameConstraints,
        ),
    ] {
        let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
        let roots = [CertificateDer::from(inputs.roots[0].clone())];
        let found = PredictedDifference::of_search(&inputs.signer, &candidates, &roots);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].1, kind);
        #[cfg(feature = "std")]
        let before = mine();
        assert_eq!(
            compared::<Webpki>(&inputs, &|_| Ok(()), &Budget::default()),
            (None, Some(Compared::Predicted)),
            "{kind:?}"
        );
        // rssig's builder rejected, so the search counts as predicted and
        // not as an accepted one.
        #[cfg(feature = "std")]
        {
            assert_eq!(mine().predicted, before.predicted + 1);
            assert_eq!(mine().predicted_accepted, before.predicted_accepted);
        }
        // The prediction is webpki's acceptance, not rssig's rejection.
        assert!(
            compare::<Rssig>(&inputs, &|_| Ok(()), &Budget::default()).is_some(),
            "{kind:?}"
        );
    }
    // Constraints RFC 5280 allows, on every certificate but the signer, have
    // no predicted difference, and are compared with rssig's builder itself.
    let allowed = with_root(
        &named,
        &constrained(&ca, Some(&[dns("example.com")]), None),
        &constrained(&root, None, Some(&[dns("example.org")])),
    );
    let candidates = [CertificateDer::from(allowed.candidates[0].clone())];
    let roots = [CertificateDer::from(allowed.roots[0].clone())];
    assert!(PredictedDifference::of_search(&allowed.signer, &candidates, &roots).is_empty());
    assert_eq!(
        compared::<Webpki>(&allowed, &|_| Ok(()), &Budget::default()),
        (None, Some(Compared::Accepted))
    );
    // A leading period no dNSName can be compared with, at a root or an
    // intermediate, has none either: rssig's builder is compared itself,
    // and accepts with webpki, the constraint never read. A name of another
    // form does not count; a subjectAltName that does not read does, since
    // the search may then compare one.
    let ip = forge::san(&[forge::tlv(0x87, &[10, 1, 2, 3])]);
    for (signer, inputs) in [
        (
            &leaf,
            with_root(&leaf, &ca, &constrained(&root, Some(&leading), None)),
        ),
        (
            &leaf,
            with_root(&leaf, &constrained(&ca, None, Some(&leading)), &root),
        ),
    ] {
        let unnamed = Inputs {
            signer: signer.clone().with(ip.clone()).der(),
            candidates: inputs.candidates.clone(),
            roots: inputs.roots.clone(),
        };
        for inputs in [&inputs, &unnamed] {
            let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
            let roots = [CertificateDer::from(inputs.roots[0].clone())];
            assert!(PredictedDifference::of_search(&inputs.signer, &candidates, &roots).is_empty());
            assert_eq!(
                compared::<Webpki>(inputs, &|_| Ok(()), &Budget::default()),
                (None, Some(Compared::Accepted))
            );
        }
    }
    let unreadable = leaf.clone().with(forge::san(&[forge::tlv(0x89, b"x")]));
    let inputs = with_root(&unreadable, &ca, &constrained(&root, Some(&leading), None));
    let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
    let roots = [CertificateDer::from(inputs.roots[0].clone())];
    assert_eq!(
        PredictedDifference::of_search(&inputs.signer, &candidates, &roots)[0].1,
        PredictedDifference::LeadingPeriodDnsConstraint
    );
}

/// PATH-022 (PATH-T073): a search in which a root or a candidate has an
/// rfc822Name constraint and the signer or a candidate an email name webpki
/// 0.103.16 compares with none, or an rfc822Name, which webpki fails under any
/// (PATH-T074), is compared with the prediction, which does as webpki does, and
/// counted as predicted: webpki as it is matches it, and
/// rssig's own builder in webpki's place does not. Without either half there
/// is no predicted difference.
#[test]
fn an_email_name_constraint_webpki_does_not_apply_is_compared_with_the_prediction() {
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let mut subject = leaf.clone();
    subject.subject = forge::name_with_email("publisher", "a@example.com");
    let mailbox = leaf.clone().with(forge::san(&[forge::other_name(
        forge::SMTP_UTF8_MAILBOX,
        "\u{51fa}@example.com",
    )]));
    let upn = [0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x14, 2, 3];
    let other_name = leaf
        .clone()
        .with(forge::san(&[forge::other_name(&upn, "a@example.com")]));
    let of_dns = root.clone().with(forge::name_constraints(
        Some(&[forge::dns("example.com")]),
        None,
    ));
    let mut named_ca = ca.clone();
    named_ca.subject = forge::name_with_email("issuer", "ca@example.com");
    let mut under = leaf.clone();
    under.issuer = named_ca.subject.clone();
    // The rfc822Name second, after a leading-period dNSName no name is
    // compared with, is still found.
    let bases = [forge::dns(".example.com"), forge::email("example.com")];
    let elsewhere = [forge::email("example.org")];
    let permitted = forge::name_constraints(Some(&elsewhere), None);
    let excluded = forge::name_constraints(None, Some(&bases));
    let inputs = |signer: &Forged, candidate: &Forged, root: &Forged| Inputs {
        signer: signer.der(),
        candidates: vec![candidate.der()],
        roots: vec![root.der()],
    };
    let found = |inputs: &Inputs| {
        let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
        let roots = [CertificateDer::from(inputs.roots[0].clone())];
        PredictedDifference::of_search(&inputs.signer, &candidates, &roots)
            .into_iter()
            .map(|(_, kind)| kind)
            .collect::<Vec<_>>()
    };
    // An rfc822Name inside a permitted subtree, or outside an excluded one:
    // rssig's builder accepts it, and webpki fails it.
    let name = leaf
        .clone()
        .with(forge::san(&[forge::email("a@example.com")]));
    for constraint in [
        forge::name_constraints(Some(&bases[1..]), None),
        forge::name_constraints(None, Some(&elsewhere)),
    ] {
        let inputs = inputs(&name, &ca, &root.clone().with(constraint));
        assert_eq!(found(&inputs), [PredictedDifference::EmailNameConstraint]);
        assert_eq!(
            compared::<Webpki>(&inputs, &|_| Ok(()), &Budget::default()),
            (None, Some(Compared::Predicted))
        );
        assert!(compare::<Rssig>(&inputs, &|_| Ok(()), &Budget::default()).is_some());
    }
    for constraint in [permitted, excluded] {
        let constrained = root.clone().with(constraint.clone());
        for inputs in [
            inputs(&subject, &ca, &constrained),
            inputs(&mailbox, &ca, &constrained),
            inputs(&subject, &ca.clone().with(constraint.clone()), &root),
            inputs(&under, &named_ca, &constrained),
        ] {
            assert_eq!(found(&inputs), [PredictedDifference::EmailNameConstraint]);
            assert_eq!(
                compared::<Webpki>(&inputs, &|_| Ok(()), &Budget::default()),
                (None, Some(Compared::Predicted))
            );
            // The prediction is webpki's acceptance, not rssig's rejection.
            assert!(compare::<Rssig>(&inputs, &|_| Ok(()), &Budget::default()).is_some());
        }
        // The constraint with no email name, another otherName among them,
        // and an email name with no such constraint or one of another form:
        // rssig's builder is compared itself.
        for inputs in [
            inputs(&leaf, &ca, &constrained),
            inputs(&other_name, &ca, &constrained),
            inputs(&subject, &ca, &of_dns),
            inputs(&subject, &ca, &root),
            inputs(&mailbox, &ca, &root),
        ] {
            assert!(found(&inputs).is_empty());
            assert_eq!(
                compared::<Webpki>(&inputs, &|_| Ok(()), &Budget::default()),
                (None, Some(Compared::Accepted))
            );
        }
    }
}
