//! Tests of the path differential itself (PATH-T028, reversed by
//! PATH-T029): it panics on each kind of difference the second builder could
//! have from rssig's, the one production uses. Each planted builder is webpki, changed in one way.
use super::*;
use crate::domain::{ErrorCode, Stage};
use crate::trust::path::Decisive;
use crate::trust::rssig_path::tests::forge::{self, Cert as Forged, NOW};
use crate::trust::rssig_path::{PathError, Rssig};
use crate::trust::webpki_path::Webpki;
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
/// to the i-th candidate, then compare `B` with it: the panic message, if the differential panicked, and what it compared, if not.
fn compared<B: PathBuilder>(
    inputs: &Inputs,
    verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
) -> (Option<String>, Option<Compared>) {
    compared_after::<B>(inputs, verdict, |_, _, _| {})
}

/// [`compared`], where rssig's builder did as `alter` makes of what it did.
fn compared_after<B: PathBuilder>(
    inputs: &Inputs,
    verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
    alter: impl FnOnce(&mut Recording, &mut Found, &mut Checked),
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
    let tally = Tally::default();
    let request = PathRequest {
        time: NOW,
        usage: forge::CODE_SIGNING,
        algorithms: crate::crypto::ALGORITHMS,
        tally: &tally,
        did: None,
    };
    let mut recording = Recording::default();
    let offered = Cell::new(0);
    let (mut first, mut checked) = counted(&request, |request| {
        Rssig::search(
            &Rssig::signer(&signer).unwrap(),
            &Rssig::anchors(&roots).unwrap(),
            &Rssig::candidates(&candidates, &TrustCache::default()),
            request,
            &|candidate| {
                let at = offered.get();
                offered.set(at + 1);
                recording.record(candidate, verdict(at))
            },
        )
    });
    alter(&mut recording, &mut first, &mut checked);
    let compared = Cell::new(None);
    let message = panic_of(|| {
        compared.set(Some(compare_search::<B>(
            &signer,
            &roots,
            &candidates,
            &request,
            recording,
            &first,
            checked,
        )));
    });
    (message, compared.get())
}

/// [`compared`]'s panic message, if the differential panicked.
fn compare<B: PathBuilder>(
    inputs: &Inputs,
    verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
) -> Option<String> {
    compared::<B>(inputs, verdict).0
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
            fn signer<'a>(
                der: &'a CertificateDer<'a>,
            ) -> Result<Self::Signer<'a>, VerificationError> {
                Webpki::signer(der)
            }
            fn anchors<'a>(
                roots: &'a [CertificateDer<'static>],
            ) -> anyhow::Result<Self::Anchors<'a>> {
                Webpki::anchors(roots)
            }
            fn candidates<'a>(
                octets: &'a [CertificateDer<'a>],
                trust: &TrustCache,
            ) -> Self::Candidates<'a> {
                Webpki::candidates(octets, trust)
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

// Checks one signature more than webpki's search, and otherwise is webpki.
planted!(ChecksMore, |signer, anchors, candidates, request, check| {
    let _ = request.algorithms[0].verify_signature(&[], &[], &[]);
    Webpki::search(signer, anchors, candidates, request, check)
});

// Fails where webpki would accept, and checks one signature more.
planted!(FailsAndChecksMore, |signer,
                              anchors,
                              candidates,
                              request,
                              check| {
    let _ = request.algorithms[0].verify_signature(&[], &[], &[]);
    Webpki::search(signer, anchors, candidates, request, check).and_then(|_| {
        Err(Box::new(SearchFailure {
            rejections: Vec::new(),
            decisive: Decisive::UnknownIssuer,
            report: PathError::UnknownIssuer.report(),
            too_deep: false,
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
        failure.report = failure.report.clone().detail("reason", "planted");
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
            too_deep: false,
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
    assert_difference(
        compare::<FailsInstead>(&two_paths(), &|_| Ok(())),
        "it fails (certificate chain validation failed: no issuer chains the signer certificate to a configured trust anchor), rssig's builder accepts",
    );
    assert_difference(
        compare::<AcceptsInstead>(&expired_issuer(), &|_| Ok(())),
        "it accepts intermediates [], anchor roots [0], rssig's builder fails",
    );
    assert_difference(
        compare::<OtherRoots>(&two_paths(), &|_| Ok(())),
        "anchor roots [0, 7], rssig's builder accepts",
    );
}

#[test]
fn webpki_agrees_where_each_planted_one_differs() {
    assert_eq!(compare::<Webpki>(&two_paths(), &|_| Ok(())), None);
    assert_eq!(
        compare::<Webpki>(&two_paths(), &|_| Err(PathRejection::Revoked)),
        None
    );
    assert_eq!(compare::<Webpki>(&expired_issuer(), &|_| Ok(())), None);
}

#[test]
fn a_builder_that_offers_candidates_in_another_order_differs() {
    // Both candidates rejected, so both are offered: the first differs.
    assert_difference(
        compare::<Reordered>(&two_paths(), &|_| Err(PathRejection::Revoked)),
        "candidate 0 is intermediates",
    );
}

#[test]
fn a_builder_that_accepts_an_expired_intermediate_differs() {
    // rssig's builder offers nothing (the issuer expired), the planted
    // builder offers the path and accepts it.
    assert_difference(
        compare::<AcceptsExpired>(&expired_issuer(), &|_| Ok(())),
        "where rssig's builder offered only 0",
    );
}

#[test]
fn a_builder_that_reports_another_decisive_failure_differs() {
    assert_difference(
        compare::<OtherDecisive>(&expired_issuer(), &|_| Ok(())),
        "its decisive failure is UnknownIssuer, rssig's builder's is Builder",
    );
}

#[test]
fn a_builder_that_reports_another_message_differs() {
    assert_difference(
        compare::<OtherReport>(&expired_issuer(), &|_| Ok(())),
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
        compare::<OtherRejections>(&two_paths(), &verdict),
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
        compare::<StopsEarly>(&two_paths(), &verdict),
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
        fn signer<'a>(_: &'a CertificateDer<'a>) -> Result<(), VerificationError> {
            // What the others report of octets that are no certificate, but
            // for its details.
            Err(VerificationError::new(
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                "invalid signer certificate: trailing data after a certificate's signed part",
            ))
        }
        fn anchors(_: &[CertificateDer<'static>]) -> anyhow::Result<()> {
            anyhow::bail!("refused")
        }
        fn candidates(_: &[CertificateDer<'_>], _: &TrustCache) {}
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
        "\"structure\":\"signed_data\"",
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

/// A report that differs only in a detail the message does not carry is a
/// difference too (LIB-T021): reports are compared whole.
#[test]
fn a_builder_that_reports_another_reason_differs() {
    assert_difference(
        compare::<OtherReason>(&expired_issuer(), &|_| Ok(())),
        "planted",
    );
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
        let request = PathRequest {
            time: NOW,
            usage: forge::CODE_SIGNING,
            algorithms,
            tally: &Tally::default(),
            did: None,
        };
        Rssig::search(
            &Rssig::signer(&signer).unwrap(),
            &Rssig::anchors(&roots).unwrap(),
            &Rssig::candidates(&candidates, &TrustCache::default()),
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
    assert!(matches!(with(3), Err(PathRejection::LacksCertSign(c)) if *c == certificate));
    assert_eq!(with(4), Err(PathRejection::Revoked));
    assert_eq!(with(5), Err(PathRejection::RevocationUnknown));
    assert!(matches!(with(6), Err(PathRejection::CertificateDefect(c, _)) if *c == certificate));
    assert!(matches!(
        with(7),
        Err(PathRejection::IssuedAfterSigning { certificate: c, at: 1_875_000_000 }) if *c == certificate
    ));
    assert!(matches!(
        with(8),
        Err(PathRejection::ExpiredAtFraction { certificate: c, at: 1_900_000_000 }) if *c == certificate
    ));
    assert!(matches!(with(10), Err(PathRejection::ChainCarriesEku(c)) if *c == certificate));
    for code in [3, 6, 7, 8, 10] {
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
        assert_eq!(compare::<Webpki>(&two_paths(), &|_| Ok(())), None);
        assert!(thread_counts().accepted > 0);
    })
    .join()
    .unwrap();
    assert_eq!(thread_counts(), before);
    assert_eq!(compare::<Webpki>(&two_paths(), &|_| Ok(())), None);
    assert_eq!(thread_counts().accepted, before.accepted + 1);
}

/// The differential compares the signatures each builder checks (PATH-T029):
/// one more differs.
#[test]
fn a_builder_that_checks_other_signatures_differs() {
    assert_difference(
        compare::<ChecksMore>(&two_paths(), &|_| Ok(())),
        "it checks 3 signature(s) over 472 octet(s), rssig's builder 2 over 472",
    );
    // A builder that ends otherwise and checks otherwise is reported for how
    // it ends.
    assert_difference(
        compare::<FailsAndChecksMore>(&two_paths(), &|_| Ok(())),
        "it fails (certificate chain validation failed: no issuer chains the signer certificate to a configured trust anchor), rssig's builder accepts",
    );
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
        compared::<Webpki>(&chain, &|_| Ok(())),
        (None, Some(Compared::Accepted))
    );
    assert_difference(
        compare::<Reordered>(&chain, &|_| Err(PathRejection::Revoked)),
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
                compared::<Webpki>(&chain, verdict),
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
        compared::<Webpki>(&inputs(&leaf, &[&plain]), &|_| Ok(())),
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
        compare::<Rssig>(&inputs(&leaf, &[&different]), &|_| {
            Err(PathRejection::Revoked)
        }),
        "it offers candidate 0",
    );
    // Reordered: the prediction offers `plain` first, the planted builder
    // `other`.
    assert_difference(
        compare::<Reordered>(&inputs(&leaf, &[&different, &plain, &other]), &|_| {
            Err(PathRejection::Revoked)
        }),
        "candidate 0 is",
    );
    // One more signature check than predicted.
    assert_difference(
        compare::<ChecksMore>(&inputs(&leaf, &[&different, &plain]), &|_| Ok(())),
        "it checks 3 signature(s) over 472 octet(s), rssig's builder with its \
         predicted differences undone (PATH-003, PATH-004, PATH-005, PATH-020, PATH-022, PATH-023, PATH-027, PATH-037, \
         PATH-039, PATH-044, PATH-045, LIMIT-001) 2 over 472",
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
            &|_| Ok(())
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
            &|_| Err(PathRejection::Revoked)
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
        compared::<Webpki>(&chain, &|_| Ok(())),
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

/// PATH-020: a search whose signer or candidate has a date before 1970, which
/// webpki 0.103.16 does not read, is compared with the prediction, which fails
/// it as webpki does; a root's validity neither reads. The first second of 1970
/// webpki reads.
#[test]
fn a_validity_before_1970_is_compared_with_the_prediction() {
    let plain = [
        Forged::leaf("publisher", 3, "issuer", 2),
        Forged::ca("issuer", 2, "root", 1),
        Forged::ca("root", 1, "root", 1),
    ];
    let long = forge::tlv(0x18, b"19691231235959Z");
    let short = forge::tlv(0x17, b"500101000000Z");
    let first = forge::tlv(0x17, b"700101000000Z");
    let late = forge::generalized(forge::NOW + 1000);
    for (at, validity, accepted, predicted) in [
        (0, [&short, &late], true, true),
        (1, [&long, &late], true, true),
        (0, [&short, &long], false, true),
        (1, [&short, &long], false, true),
        (2, [&short, &long], true, false),
        (0, [&first, &late], true, false),
        (1, [&first, &late], true, false),
    ] {
        let mut certs = plain.clone();
        certs[at].validity = forge::seq(&validity.map(Clone::clone));
        let [signer, ca, root] = certs.map(|cert| cert.der());
        let inputs = Inputs {
            signer,
            candidates: vec![ca],
            roots: vec![root],
        };
        let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
        let roots = [CertificateDer::from(inputs.roots[0].clone())];
        let found: Vec<_> = PredictedDifference::of_search(&inputs.signer, &candidates, &roots)
            .into_iter()
            .map(|(_, kind)| kind)
            .collect();
        let (kinds, compared_as): (&[_], _) = if predicted {
            (&[PredictedDifference::EarlyValidity], Compared::Predicted)
        } else {
            (&[], Compared::Accepted)
        };
        assert_eq!(found, kinds);
        #[cfg(feature = "std")]
        let before = mine();
        assert_eq!(
            compared::<Webpki>(&inputs, &|_| Ok(())),
            (None, Some(compared_as))
        );
        #[cfg(feature = "std")]
        assert_eq!(
            mine().predicted_accepted - before.predicted_accepted,
            usize::from(accepted && predicted)
        );
        #[cfg(not(feature = "std"))]
        let _ = accepted;
        // rssig's own builder is not what webpki is held to.
        if predicted {
            assert!(compare::<Rssig>(&inputs, &|_| Ok(())).is_some());
        }
    }
}

/// PATH-039 (PATH-T032): a search whose signer or candidate meets the
/// key-identifier rule of rssig's search, which webpki 0.103.16 does not
/// have, is compared with the prediction, which takes no such rule, and
/// counted as predicted: webpki as it is matches it, and rssig's own builder
/// in webpki's place, which keeps the rule, does not. A certificate that is not
/// self-issued, a root without either identifier, and a candidate that cannot
/// issue, meet none.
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
    let mut own_name = leaf.clone();
    own_name.subject = forge::name("issuer");
    let empty =
        without(&own_name, 35).with(forge::extension(&forge::id_ce(35), false, &[0x30, 0x00]));
    // The CA of one name with its root, whose key the leaf is signed by.
    let rekeyed = Forged::ca("root", 2, "root", 1);
    let below = Forged::leaf("publisher", 3, "root", 2);
    for (inputs, kind) in [
        (
            inputs(&without(&own_name, 35), &ca, &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
        (
            inputs(&empty, &ca, &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
        (
            inputs(&below, &without(&rekeyed, 35), &root),
            PredictedDifference::MissingAuthorityKeyIdentifier,
        ),
        (
            inputs(&below, &without(&rekeyed, 14), &root),
            PredictedDifference::MissingSubjectKeyIdentifier,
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
            compared::<Webpki>(&inputs, &|_| Ok(())),
            (None, Some(Compared::Predicted)),
            "{kind:?}"
        );
        #[cfg(feature = "std")]
        {
            assert_eq!(mine().predicted, before.predicted + 1);
            assert_eq!(mine().predicted_accepted, before.predicted_accepted);
        }
        // The prediction is webpki's acceptance, not rssig's rejection.
        assert!(compare::<Rssig>(&inputs, &|_| Ok(())).is_some(), "{kind:?}");
    }
    // A self-issued CA signer (PATH-003) meets the second rule too.
    let signer = without(&Forged::ca("issuer", 5, "issuer", 2), 14);
    let own = inputs(&signer, &ca, &root);
    let candidates = [CertificateDer::from(own.candidates[0].clone())];
    let roots = [CertificateDer::from(own.roots[0].clone())];
    let found = PredictedDifference::of_search(&own.signer, &candidates, &roots);
    for kind in [
        PredictedDifference::CaSigner,
        PredictedDifference::MissingSubjectKeyIdentifier,
    ] {
        assert!(found.iter().any(|(_, found)| *found == kind), "{found:?}");
    }
    assert_eq!(
        compared::<Webpki>(&own, &|_| Ok(())),
        (None, Some(Compared::Predicted))
    );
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
    // Nor a signer or an intermediate that is not self-issued.
    let bare = inputs(&without(&leaf, 35), &without(&without(&ca, 35), 14), &root);
    for inputs in [inputs(&leaf, &ca, &bare_root), beside, bare] {
        let candidates: Vec<CertificateDer<'_>> = inputs
            .candidates
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let roots = [CertificateDer::from(inputs.roots[0].clone())];
        assert!(PredictedDifference::of_search(&inputs.signer, &candidates, &roots).is_empty());
        assert_eq!(
            compared::<Webpki>(&inputs, &|_| Ok(())),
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
            compared::<Webpki>(&chain, &|_| Ok(())),
            (None, Some(expected))
        );
        let ours = compare::<Rssig>(&chain, &|_| Ok(()));
        if differs {
            assert_difference(ours, "its decisive failure is UnknownIssuer");
        } else {
            assert_eq!(ours, None);
        }
    }
}

/// LIMIT-001: a search in which rssig's builder made more path-build calls
/// than webpki's 200,000 is compared with the prediction, which stops there,
/// whether rssig's accepted, failed otherwise or stopped at its own 262,144,
/// and counted as predicted; one that made fewer is compared with rssig's
/// own. A second builder that goes on as rssig's does, or checks one signature
/// more than predicted, differs.
#[test]
fn a_search_past_webpkis_path_build_calls_is_compared_with_the_prediction() {
    use crate::trust::rssig_path::tests::crossing_decoys;
    for (calls, kind) in [
        (200_000, None),
        (200_001, Some(PredictedDifference::PathBuildCalls)),
    ] {
        let found = PredictedDifference::of_build_calls(calls);
        assert_eq!(found.map(|(_, kind)| kind), kind);
    }
    let search = |crossing, root_key| {
        let (leaf, issuers) = crossing_decoys(6, crossing);
        let issuers: Vec<&Forged> = issuers.iter().collect();
        let mut chain = inputs(&leaf, &issuers);
        chain.roots = vec![Forged::ca("root", root_key, "root", root_key).der()];
        chain
    };
    let predicted = (None, Some(Compared::Predicted));
    let accepts = |chain: &Inputs| compared::<Webpki>(chain, &|_| Ok(()));
    #[cfg(feature = "std")]
    let before = mine();
    // Accepted after 212,023 calls.
    let accepted = search(8, 1);
    assert_eq!(accepts(&accepted), predicted);
    #[cfg(feature = "std")]
    assert_eq!(mine().predicted_accepted, before.predicted_accepted + 1);
    // Failed after as many, for a root of another key.
    assert_eq!(accepts(&search(8, 2)), predicted);
    // Stopped after 262,144.
    assert_eq!(accepts(&search(9, 1)), predicted);
    #[cfg(feature = "std")]
    {
        assert_eq!(mine().predicted, before.predicted + 3);
        assert_eq!(mine().predicted_accepted, before.predicted_accepted + 1);
    }
    // 133,861 calls: webpki ends as rssig does.
    let within = search(7, 1);
    assert_eq!(accepts(&within), (None, Some(Compared::Accepted)));
    // Not as predicted: it accepts, where webpki stops.
    assert_difference(
        compare::<Rssig>(&accepted, &|_| Ok(())),
        "it offers candidate 0, where rssig's builder with its predicted differences undone",
    );
    assert_difference(
        compare::<ChecksMore>(&accepted, &|_| Ok(())),
        "it checks 1 signature(s) over 0 octet(s)",
    );
}

/// LIMIT-001: rssig's builder past webpki's path-build calls is still held to
/// webpki: a search that needs fewer calls than webpki's limit, had rssig's
/// builder spent more on it, differs, and so does one whose first offers are
/// not the prediction's.
#[test]
fn a_search_that_need_not_pass_webpkis_path_build_calls_differs() {
    use crate::trust::rssig_path::tests::crossing_decoys;
    let search = |crossing, first: &[&Forged]| {
        let (leaf, issuers) = crossing_decoys(6, crossing);
        let issuers: Vec<&Forged> = first.iter().copied().chain(&issuers).collect();
        inputs(&leaf, &issuers)
    };
    // 133,861 calls, as many as webpki needs.
    let within = search(7, &[]);
    let wasteful = |_: &mut Recording, _: &mut Found, checked: &mut Checked| {
        assert_eq!(checked.did.build_calls, 133_861);
        checked.did.build_calls = 200_001;
    };
    assert_difference(
        compared_after::<Webpki>(&within, &|_| Ok(()), wasteful).0,
        "ends after 133861 path-build calls, not at webpki's limit",
    );
    // The real issuer again, before the decoys, which both offer first and
    // rssig's check refuses; then both go on to webpki's limit, and rssig's
    // builder past it.
    let mut refused = crossing_decoys(6, 9).1.pop().unwrap();
    refused.serial = vec![0x02, 1, 0x55];
    let past = search(8, &[&refused]);
    let refuse_first = |at| match at {
        0 => Err(PathRejection::Revoked),
        _ => Ok(()),
    };
    assert_eq!(
        compared::<Webpki>(&past, &refuse_first),
        (None, Some(Compared::Predicted))
    );
    let elsewhere = |recording: &mut Recording, _: &mut Found, _: &mut Checked| {
        let offered = recording.offered.get_mut();
        let offer = Offered {
            intermediates: offered[0].intermediates.clone(),
            anchor_roots: vec![1],
            verdict: Err(PathRejection::Revoked),
        };
        offered.insert(0, offer);
    };
    // So too where a certificate on no path has a predicted difference.
    let mut beside = search(8, &[&refused]);
    beside.candidates.push(early("stray").der());
    for chain in [&past, &beside] {
        assert_difference(
            compared_after::<Webpki>(chain, &refuse_first, elsewhere).0,
            "does not first offer the",
        );
    }
}

/// A CA valid from before 1970, a predicted difference (PATH-020).
fn early(subject: &str) -> Forged {
    let mut ca = Forged::ca(subject, 9, "root", 1);
    ca.validity = forge::seq(&[
        forge::tlv(0x17, b"500101000000Z"),
        forge::generalized(NOW + 1000),
    ]);
    ca
}

/// PATH-T056: rssig's search records the entry of each rule webpki lacks
/// where the rule takes part, and none where a certificate that meets it is on
/// no path or both builders end alike. Where it recorded none, its result is
/// held to the prediction's: the other result differs. Where it recorded one,
/// the other result is compared with nothing.
#[test]
fn a_search_no_predicted_rule_took_part_in_is_held_to_the_prediction() {
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let chain = |signer: &Forged, candidates: &[&Forged], root: &Forged| Inputs {
        signer: signer.der(),
        candidates: candidates.iter().map(|c| c.der()).collect(),
        roots: vec![root.der()],
    };
    let permitted = |base: Vec<u8>| forge::name_constraints(Some(&[base]), None);
    let excluded = |base: Vec<u8>| forge::name_constraints(None, Some(&[base]));
    let under = |constraints: Vec<u8>| root.clone().with(constraints);
    let named = |name: Vec<u8>| leaf.clone().with(forge::san(&[name]));
    let directory = |cn: &str| forge::tlv(0xa4, &forge::name(cn));
    let uri = |text: &str| forge::tlv(0x86, text.as_bytes());
    let mut rows: Vec<(&str, Inputs, &[&str])> = Vec::new();

    // PATH-020.
    let mut early_leaf = leaf.clone();
    early_leaf.validity = early("x").validity;
    let mut early_ca = ca.clone();
    early_ca.validity = early("x").validity;
    rows.push((
        "early signer",
        chain(&early_leaf, &[&ca], &root),
        &["PATH-020"],
    ));
    rows.push((
        "early issuer",
        chain(&leaf, &[&early_ca], &root),
        &["PATH-020"],
    ));
    rows.push((
        "early stray",
        chain(&leaf, &[&early("stray"), &ca], &root),
        &[],
    ));

    // PATH-003.
    let ca_signer = Forged::ca("publisher", 3, "issuer", 2);
    rows.push((
        "a signer that is a CA",
        chain(&ca_signer, &[&ca], &root),
        &["PATH-003"],
    ));

    // PATH-023.
    let empty = forge::name_constraints(Some(&[]), None);
    rows.push((
        "empty",
        chain(&leaf, &[&ca], &under(empty.clone())),
        &["PATH-023"],
    ));
    let stray = Forged::ca("stray", 9, "root", 1);
    let empty_stray = stray.clone().with(empty);
    rows.push((
        "empty stray",
        chain(&leaf, &[&ca, &empty_stray], &root),
        &[],
    ));
    let dns = named(forge::dns("*.example.com"));
    let leading = excluded(forge::dns(".www.example.com"));
    rows.push((
        "leading period",
        chain(&dns, &[&ca], &under(leading.clone())),
        &["PATH-023"],
    ));
    rows.push((
        "leading period, read alike",
        chain(&dns, &[&ca], &under(excluded(forge::dns(".example.com")))),
        &[],
    ));
    let dns_stray = stray
        .clone()
        .with(forge::san(&[forge::dns("*.example.com")]));
    rows.push((
        "leading period over a stray's name",
        chain(&leaf, &[&ca, &dns_stray], &under(leading)),
        &[],
    ));

    // PATH-022. A name outside each permitted subtree, or within an excluded
    // one, fails in both.
    let address = named(forge::email("a@example.com"));
    let mailbox = named(forge::other_name(
        forge::SMTP_UTF8_MAILBOX,
        "\u{51fa}@example.com",
    ));
    let mut subject = leaf.clone();
    subject.subject = forge::name_with_email("publisher", "a@example.com");
    let site = named(uri("https://a.example.com/"));
    let (inside, outside) = (forge::email("example.com"), forge::email("example.org"));
    let rule: &[&str] = &["PATH-022"];
    for (what, signer, constraints, departures) in [
        (
            "directory, excluded elsewhere",
            &leaf,
            excluded(directory("x")),
            rule,
        ),
        (
            "directory, excluded",
            &leaf,
            excluded(directory("issuer")),
            &[],
        ),
        ("directory, outside", &leaf, permitted(directory("x")), &[]),
        (
            "directory, inside",
            &leaf,
            permitted(directory("issuer")),
            rule,
        ),
        (
            "URI, excluded elsewhere",
            &site,
            excluded(uri("example.org")),
            rule,
        ),
        ("URI, excluded", &site, excluded(uri(".example.com")), &[]),
        ("URI, outside", &site, permitted(uri("example.org")), &[]),
        ("URI, inside", &site, permitted(uri(".example.com")), rule),
        (
            "email, excluded elsewhere",
            &address,
            excluded(outside.clone()),
            rule,
        ),
        ("email, excluded", &address, excluded(inside.clone()), &[]),
        ("email, inside", &address, permitted(inside.clone()), rule),
        (
            "email, malformed constraint",
            &address,
            permitted(forge::email("@")),
            &[],
        ),
        (
            "mailbox, excluded elsewhere",
            &mailbox,
            excluded(outside.clone()),
            &[],
        ),
        (
            "mailbox, excluded",
            &mailbox,
            excluded(inside.clone()),
            rule,
        ),
        (
            "mailbox, outside",
            &mailbox,
            permitted(outside.clone()),
            rule,
        ),
        ("subject's email", &subject, permitted(outside), rule),
    ] {
        rows.push((what, chain(signer, &[&ca], &under(constraints)), departures));
    }

    // PATH-005, PATH-004: "ca" renewed its key.
    let old_key = Forged::ca("ca", 4, "root", 1);
    let new_key = Forged::ca("ca", 5, "ca", 4);
    let renewed = Forged::leaf("publisher", 3, "ca", 5);
    let direct = Forged::leaf("publisher", 3, "ca", 4);
    let harmless = under(excluded(forge::dns("example.org")));
    rows.push((
        "exempt from names",
        chain(&renewed, &[&new_key, &old_key], &harmless),
        &["PATH-005"],
    ));
    rows.push((
        "none exempt from names",
        chain(&direct, &[&new_key, &old_key], &harmless),
        &[],
    ));
    let limit = |length| {
        let mut limited = old_key.clone();
        limited.extensions.as_mut().unwrap()[0] = forge::basic_constraints(true, Some(length));
        limited
    };
    rows.push((
        "exempt from length",
        chain(&renewed, &[&new_key, &limit(0)], &root),
        &["PATH-004"],
    ));
    rows.push((
        "length not reached",
        chain(&renewed, &[&new_key, &limit(1)], &root),
        &[],
    ));

    // PATH-037.
    let spelled = Forged::ca("ISSUER", 2, "root", 1);
    let at_root = Forged::leaf("publisher", 3, "ROOT", 1);
    let looped = Forged::leaf("publisher", 3, "PUBLISHER", 3);
    let above = Forged::ca("PUBLISHER", 3, "root", 1);
    rows.push((
        "issuer spelled otherwise",
        chain(&leaf, &[&spelled], &root),
        &["PATH-037"],
    ));
    rows.push((
        "root spelled otherwise",
        chain(&at_root, &[], &root),
        &["PATH-037"],
    ));
    rows.push((
        "loop spelled otherwise",
        chain(&looped, &[&above], &root),
        &["PATH-037"],
    ));
    rows.push((
        "strays spelled otherwise",
        chain(
            &leaf,
            &[&ca, &stray, &Forged::ca("STRAY", 8, "root", 1)],
            &root,
        ),
        &[],
    ));

    // PATH-039.
    let bare = |cert: &Forged| {
        let mut cert = cert.clone();
        cert.extensions.as_mut().unwrap().truncate(1);
        cert.subject = cert.issuer.clone();
        cert
    };
    rows.push((
        "no key identifier",
        chain(&bare(&leaf), &[&ca], &root),
        &["PATH-039"],
    ));
    rows.push(("a stray's", chain(&leaf, &[&bare(&stray), &ca], &root), &[]));

    // PATH-044: refused by both, so counted by rssig only where it is named,
    // which decides nothing where another failure ranks higher.
    let unread = |cert: &Forged| {
        let mut cert = cert.clone();
        cert.trailing = vec![0x05, 0x00];
        cert
    };
    let mut expired = ca.clone();
    expired.validity = forge::validity(NOW - 200, NOW - 100);
    rows.push((
        "unread stray",
        chain(&leaf, &[&unread(&stray)], &root),
        &["PATH-044"],
    ));
    rows.push(("unread issuer", chain(&leaf, &[&unread(&ca)], &root), &[]));
    rows.push((
        "unread stray, accepted",
        chain(&leaf, &[&unread(&stray), &ca], &root),
        &[],
    ));
    rows.push((
        "unread stray below an expiry",
        chain(&leaf, &[&unread(&stray), &expired], &root),
        &[],
    ));

    // PATH-027, PATH-045: refused by webpki alone, or for another reason.
    let critical = |cert: &Forged| cert.clone().with(critical_policies());
    let identified = |cert: &Forged, unused: u8| {
        let mut cert = cert.clone();
        cert.after_spki = forge::tlv(0x81, &[unused, 1]);
        cert
    };
    let repeated = critical(&ca).with(forge::basic_constraints(true, None));
    let mut other = ca.clone();
    other.serial = forge::tlv(0x02, &[77]);
    rows.push((
        "policies",
        chain(&leaf, &[&critical(&ca)], &root),
        &["PATH-027"],
    ));
    rows.push((
        "policies, then malformed",
        chain(&leaf, &[&repeated], &root),
        &["PATH-027"],
    ));
    rows.push((
        "a stray's policies",
        chain(&leaf, &[&critical(&stray)], &root),
        &["PATH-027"],
    ));
    rows.push((
        "policies not tried",
        chain(&leaf, &[&other, &critical(&ca)], &root),
        &[],
    ));
    rows.push((
        "identifier",
        chain(&leaf, &[&identified(&ca, 0)], &root),
        &["PATH-045"],
    ));
    rows.push((
        "malformed identifier",
        chain(&leaf, &[&identified(&ca, 9)], &root),
        &["PATH-045"],
    ));

    for (what, inputs, departures) in rows {
        let took = RefCell::new(Vec::new());
        let note = |_: &mut Recording, _: &mut Found, checked: &mut Checked| {
            took.borrow_mut()
                .extend(checked.did.departures.iter().copied());
        };
        assert_eq!(
            compared_after::<Webpki>(&inputs, &|_| Ok(()), note),
            (None, Some(Compared::Predicted)),
            "{what}"
        );
        assert_eq!(took.into_inner(), departures, "{what}");
        let other_result = |_: &mut Recording, found: &mut Found, _: &mut Checked| {
            *found = match found {
                Ok(_) => Err(Box::new(SearchFailure {
                    rejections: Vec::new(),
                    decisive: Decisive::UnknownIssuer,
                    report: PathError::UnknownIssuer.report(),
                    too_deep: false,
                })),
                Err(_) => Ok(AcceptedPath {
                    intermediates: Vec::new(),
                    anchor_roots: vec![0],
                }),
            };
        };
        let message = compared_after::<Webpki>(&inputs, &|_| Ok(()), other_result).0;
        if departures.is_empty() {
            assert_difference(message, "of which the search took no rule");
        } else {
            assert_eq!(message, None, "{what}");
        }
    }
}

/// PATH-T056: such a search is held to all the prediction did: what it
/// offered, its report as rssig writes it, the signatures it checked and its
/// path-build calls. A path offered twice has the verdict of its place.
#[test]
fn a_search_held_to_the_prediction_is_held_to_all_of_it() {
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let twice = inputs(&leaf, &[&early("stray"), &ca, &ca]);
    let second = |at| match at {
        0 => Err(PathRejection::Revoked),
        _ => Ok(()),
    };
    let predicted = (None, Some(Compared::Predicted));
    assert_eq!(compared::<Webpki>(&twice, &second), predicted);
    let changed = |alter: fn(&mut Recording, &mut Found, &mut Checked)| {
        compared_after::<Webpki>(&twice, &second, alter).0
    };
    assert_difference(
        changed(|recording, _, _| {
            let offered = recording.offered.get_mut();
            let offer = Offered {
                intermediates: Vec::new(),
                anchor_roots: vec![1],
                verdict: Ok(()),
            };
            offered.push(offer);
        }),
        "it offers 2 candidate(s), not the 3",
    );
    assert_difference(
        changed(|recording, _, _| recording.offered.get_mut()[1].anchor_roots = vec![1]),
        "it offers 2 candidate(s), not the 2",
    );
    assert_difference(
        changed(|_, _, checked| checked.signatures += 1),
        "it checks 4 signature(s)",
    );
    assert_difference(
        changed(|_, _, checked| checked.did.build_calls += 1),
        "it makes 2 path-build call(s), rssig's builder 3",
    );
    // A report lists purposes with their octets, which webpki's does not.
    let purposed = ca.clone().with(forge::eku(&[forge::SERVER_AUTH]));
    let purposed = inputs(&leaf, &[&early("stray"), &purposed]);
    assert_eq!(compared::<Webpki>(&purposed, &|_| Ok(())), predicted);
    let reworded = |_: &mut Recording, found: &mut Found, _: &mut Checked| {
        let failure = found.as_mut().err().unwrap();
        failure.report = failure.report.clone().detail("reason", "planted");
    };
    assert_difference(
        compared_after::<Webpki>(&purposed, &|_| Ok(()), reworded).0,
        "its report is",
    );
}

/// PATH-T056: a rule rssig's search took where no certificate was found to
/// meet one is a predicted difference the differential failed to find.
#[test]
fn a_rule_taken_in_a_search_of_no_predicted_difference_differs() {
    let took = |_: &mut Recording, _: &mut Found, checked: &mut Checked| {
        checked.did.departures.insert("PATH-022");
    };
    assert_difference(
        compared_after::<Webpki>(&two_paths(), &|_| Ok(()), took).0,
        "took {\"PATH-022\"} in a search of no predicted difference",
    );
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
                compared::<Webpki>(&chain, &|_| Ok(())),
                (None, Some(Compared::Predicted)),
                "{subject}"
            );
        }
    }
}

/// PATH-023 (PATH-T033): a search in which a candidate or a root meets one of
/// rssig's name-constraint rules that webpki 0.103.16 does not have is compared with the prediction, which reads it as webpki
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
    let named = leaf.clone().with(forge::san(&[dns("*.example.com")]));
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
    let leading = [dns(".www.example.com")];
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
            with_root(&named, &ca, &constrained(&root, None, Some(&leading))),
            PredictedDifference::LeadingPeriodDnsConstraint,
        ),
        (
            with_root(&named, &constrained(&ca, None, Some(&leading)), &root),
            PredictedDifference::LeadingPeriodDnsConstraint,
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
            compared::<Webpki>(&inputs, &|_| Ok(())),
            (None, Some(Compared::Predicted)),
            "{kind:?}"
        );
        // rssig's builder rejects the empty one and accepts the other.
        #[cfg(feature = "std")]
        {
            let accepted = kind == PredictedDifference::LeadingPeriodDnsConstraint;
            assert_eq!(mine().predicted, before.predicted + 1);
            assert_eq!(
                mine().predicted_accepted,
                before.predicted_accepted + usize::from(accepted)
            );
        }
        // The prediction is webpki's result, not rssig's.
        assert!(compare::<Rssig>(&inputs, &|_| Ok(())).is_some(), "{kind:?}");
    }
    // Constraints RFC 5280 allows have no predicted difference, nor does a
    // signer's own (PATH-036), and are compared with rssig's builder itself.
    let within = leaf.clone().with(forge::san(&[dns("a.example.com")]));
    let allowed = with_root(
        &constrained(&within, Some(&[dns("example.org")]), Some(&[])),
        &constrained(&ca, Some(&[dns("example.com")]), None),
        &constrained(&root, None, Some(&[dns("example.org")])),
    );
    let candidates = [CertificateDer::from(allowed.candidates[0].clone())];
    let roots = [CertificateDer::from(allowed.roots[0].clone())];
    assert!(PredictedDifference::of_search(&allowed.signer, &candidates, &roots).is_empty());
    assert_eq!(
        compared::<Webpki>(&allowed, &|_| Ok(())),
        (None, Some(Compared::Accepted))
    );
    // A leading period no wildcard is compared with, or a permitted one, at a
    // root or an intermediate, has none either: rssig's builder is compared
    // itself, and accepts with webpki. A name of another form does not count; a
    // subjectAltName that does not read does, since the search may then compare
    // a wildcard.
    let plain = forge::san(&[dns("a.www.example.com"), forge::tlv(0x87, &[10, 1, 2, 3])]);
    for (signer, inputs) in [
        (
            &leaf,
            with_root(&leaf, &ca, &constrained(&root, Some(&leading), None)),
        ),
        (
            &leaf,
            with_root(&leaf, &constrained(&ca, Some(&leading), None), &root),
        ),
    ] {
        let unnamed = Inputs {
            signer: signer.clone().with(plain.clone()).der(),
            candidates: inputs.candidates.clone(),
            roots: inputs.roots.clone(),
        };
        for inputs in [&inputs, &unnamed] {
            let candidates = [CertificateDer::from(inputs.candidates[0].clone())];
            let roots = [CertificateDer::from(inputs.roots[0].clone())];
            assert!(PredictedDifference::of_search(&inputs.signer, &candidates, &roots).is_empty());
            assert_eq!(
                compared::<Webpki>(inputs, &|_| Ok(())),
                (None, Some(Compared::Accepted))
            );
        }
    }
    let unreadable = leaf.clone().with(forge::san(&[forge::tlv(0x89, b"x")]));
    let inputs = with_root(&unreadable, &ca, &constrained(&root, None, Some(&leading)));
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
            compared::<Webpki>(&inputs, &|_| Ok(())),
            (None, Some(Compared::Predicted))
        );
        assert!(compare::<Rssig>(&inputs, &|_| Ok(())).is_some());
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
                compared::<Webpki>(&inputs, &|_| Ok(())),
                (None, Some(Compared::Predicted))
            );
            // The prediction is webpki's acceptance, not rssig's rejection.
            assert!(compare::<Rssig>(&inputs, &|_| Ok(())).is_some());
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
                compared::<Webpki>(&inputs, &|_| Ok(())),
                (None, Some(Compared::Accepted))
            );
        }
    }
}

/// PATH-020: a verdict that names a certificate takes none with a date before
/// 1970, which webpki offers on no path: here an unrelated candidate, the only
/// certificate before the CA that x509-cert decodes.
#[cfg(all(feature = "std", feature = "chain-harness"))]
#[test]
fn a_raw_verdict_names_no_certificate_with_a_date_before_1970() {
    let mut signer = Forged::leaf("publisher", 3, "issuer", 2);
    signer.serial = forge::tlv(0x02, &[1; 22]);
    assert!(DecodedCertificate::decode(&signer.der()).is_err());
    let ca = Forged::ca("issuer", 2, "root", 1).der();
    let root = Forged::ca("root", 1, "root", 1).der();
    let early = forge::tlv(0x17, b"500101000000Z");
    let ended = forge::tlv(0x18, b"19691231235959Z");
    let late = forge::generalized(NOW + 1000);
    for validity in [[&early, &ended], [&early, &late], [&late, &ended]] {
        let mut other = Forged::ca("unrelated", 5, "unrelated", 5);
        other.validity = forge::seq(&validity.map(Clone::clone));
        assert!(DecodedCertificate::decode(&other.der()).is_ok());
        for code in [7, 8] {
            let mut data = signer.der();
            data.extend(other.der());
            data.extend(forge::tlv(0x04, &[0, code]));
            crate::harness::compare_paths_input(&data, &[&ca], &[&root], NOW);
        }
    }
}

/// PATH-022: a URI constraint over a URI, inside the subtree or not, is
/// compared with the prediction, which is webpki's rejection; with no URI, or
/// with no such constraint, rssig's builder is compared itself.
#[test]
fn a_uri_constraint_over_a_uri_is_compared_with_the_prediction() {
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let uri = |text: &str| forge::tlv(0x86, text.as_bytes());
    let names = forge::san(&[uri("https://a.example.com/")]);
    let named = leaf.clone().with(names.clone());
    let (inside, outside) = ([uri(".example.com")], [uri("example.org")]);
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
    for (constraint, accepted) in [
        (forge::name_constraints(Some(&inside), None), true),
        (forge::name_constraints(None, Some(&outside)), true),
        (forge::name_constraints(Some(&outside), None), false),
        (forge::name_constraints(None, Some(&inside)), false),
    ] {
        let constrained = root.clone().with(constraint.clone());
        for inputs in [
            inputs(&named, &ca, &constrained),
            inputs(&named, &ca.clone().with(constraint.clone()), &root),
            inputs(&leaf, &ca.clone().with(names.clone()), &constrained),
        ] {
            assert_eq!(found(&inputs), [PredictedDifference::UriNameConstraint]);
            assert_eq!(
                compared::<Webpki>(&inputs, &|_| Ok(())),
                (None, Some(Compared::Predicted))
            );
            // The prediction is webpki's rejection, not rssig's acceptance.
            assert_eq!(compare::<Rssig>(&inputs, &|_| Ok(())).is_some(), accepted);
        }
        for inputs in [inputs(&leaf, &ca, &constrained), inputs(&named, &ca, &root)] {
            assert!(found(&inputs).is_empty());
            assert_eq!(compare::<Webpki>(&inputs, &|_| Ok(())), None);
        }
    }
}

/// PATH-004, PATH-005, PATH-022: a search under a directoryName constraint, or
/// with a self-issued issuer under a name constraint or a path length it takes
/// rssig past, is compared with the prediction, which webpki matches, and one
/// with neither is not.
#[test]
fn a_directory_constraint_and_a_self_issued_issuer_are_compared_with_the_prediction() {
    let root = Forged::ca("root", 1, "root", 1);
    let old_key = Forged::ca("ca", 4, "root", 1);
    let new_key = Forged::ca("ca", 5, "ca", 4);
    let leaf = Forged::leaf("publisher", 3, "ca", 5);
    let direct = Forged::leaf("publisher", 3, "ca", 4);
    let stray = Forged::ca("stray", 6, "stray", 6);
    let excluded = |base: Vec<u8>| forge::name_constraints(None, Some(&[base]));
    let directory = excluded(forge::tlv(0xa4, &forge::name("x")));
    let mut limited = old_key.clone();
    limited.extensions.as_mut().unwrap()[0] = forge::basic_constraints(true, Some(0));
    for (signer, candidates, root, kinds) in [
        (
            &direct,
            vec![&old_key],
            root.clone().with(directory.clone()),
            &[PredictedDifference::DirectoryNameConstraint][..],
        ),
        (
            &leaf,
            vec![&new_key, &old_key],
            root.clone().with(directory),
            &[
                PredictedDifference::DirectoryNameConstraint,
                PredictedDifference::SelfIssuedIssuer,
            ],
        ),
        (
            &leaf,
            vec![&new_key, &limited],
            root.clone(),
            &[PredictedDifference::SelfIssuedIssuer],
        ),
        (&leaf, vec![&new_key, &old_key], root.clone(), &[]),
        // Nothing of the self-issued one's name could stand above it.
        (&direct, vec![&stray, &limited], root.clone(), &[]),
    ] {
        let chain = Inputs {
            signer: signer.der(),
            candidates: candidates.iter().map(|c| c.der()).collect(),
            roots: vec![root.der()],
        };
        let candidates: Vec<_> = chain
            .candidates
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let roots = [CertificateDer::from(chain.roots[0].clone())];
        let found: Vec<_> = PredictedDifference::of_search(&chain.signer, &candidates, &roots)
            .into_iter()
            .map(|(_, kind)| kind)
            .collect();
        assert_eq!(found, kinds);
        let compared = compared::<Webpki>(&chain, &|_| Ok(()));
        if kinds.is_empty() {
            assert_eq!(compared, (None, Some(Compared::Accepted)));
        } else {
            assert_eq!(compared, (None, Some(Compared::Predicted)));
            // The prediction is webpki's failure, not rssig's acceptance.
            assert!(compare::<Rssig>(&chain, &|_| Ok(())).is_some());
        }
    }
}
