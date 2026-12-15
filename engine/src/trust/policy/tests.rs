//! The policy tree's steps, each against RFC 5280 section 6.1, with no
//! fixture: certificates are only their policy extensions.
use super::*;
use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// An OID's content octets from its dotted form.
fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut out = Vec::new();
    let mut push = |mut arc: u64| {
        let mut octets = vec![(arc & 0x7f) as u8];
        arc >>= 7;
        while arc > 0 {
            octets.push(0x80 | (arc & 0x7f) as u8);
            arc >>= 7;
        }
        octets.reverse();
        out.extend(octets);
    };
    push(arcs[0] * 40 + arcs[1]);
    for arc in &arcs[2..] {
        push(*arc);
    }
    out
}

fn oid_tlv(dotted: &str) -> Vec<u8> {
    tlv(0x06, &oid(dotted))
}

const ANY: &str = "2.5.29.32.0";
const P1: &str = "1.2.3.1";
const P2: &str = "1.2.3.2";
const P3: &str = "1.2.3.3";

/// certificatePolicies asserting `policies`, without qualifiers.
fn policies(policies: &[&str]) -> Vec<u8> {
    seq(&policies
        .iter()
        .map(|p| seq(&[oid_tlv(p)]))
        .collect::<Vec<_>>())
}

fn mappings(pairs: &[(&str, &str)]) -> Vec<u8> {
    seq(&pairs
        .iter()
        .map(|(i, s)| seq(&[oid_tlv(i), oid_tlv(s)]))
        .collect::<Vec<_>>())
}

fn constraints(require: Option<u8>, inhibit: Option<u8>) -> Vec<u8> {
    let mut parts = Vec::new();
    if let Some(r) = require {
        parts.push(tlv(0x80, &[r]));
    }
    if let Some(i) = inhibit {
        parts.push(tlv(0x81, &[i]));
    }
    seq(&parts)
}

fn skip(count: u8) -> Vec<u8> {
    tlv(0x02, &[count])
}

/// A certificate's policy extensions, owned.
#[derive(Clone, Default)]
struct Cert {
    self_issued: bool,
    policies: Option<Vec<u8>>,
    mappings: Option<Vec<u8>>,
    constraints: Option<Vec<u8>>,
    inhibit: Option<Vec<u8>>,
}

impl Cert {
    fn asserting(list: &[&str]) -> Self {
        Self {
            policies: Some(policies(list)),
            ..Self::default()
        }
    }
    fn mapping(mut self, pairs: &[(&str, &str)]) -> Self {
        self.mappings = Some(mappings(pairs));
        self
    }
    fn constrained(mut self, require: Option<u8>, inhibit: Option<u8>) -> Self {
        self.constraints = Some(constraints(require, inhibit));
        self
    }
    fn inhibiting_any(mut self, count: u8) -> Self {
        self.inhibit = Some(skip(count));
        self
    }
    fn self_issued(mut self) -> Self {
        self.self_issued = true;
        self
    }
    fn view(&self) -> PolicyCert<'_> {
        PolicyCert {
            self_issued: self.self_issued,
            policies: self.policies.as_deref(),
            mappings: self.mappings.as_deref(),
            constraints: self.constraints.as_deref(),
            inhibit_any_policy: self.inhibit.as_deref(),
        }
    }
}

fn run(path: &[Cert], inputs: &PolicyInputs<'_>) -> Result<(), PolicyFailure> {
    let views: Vec<_> = path.iter().map(Cert::view).collect();
    process(&views, inputs)
}

fn rssig(path: &[Cert]) -> Result<(), PolicyFailure> {
    run(path, &PolicyInputs::RSSIG)
}

fn explicit() -> PolicyInputs<'static> {
    PolicyInputs {
        explicit_policy: true,
        ..PolicyInputs::RSSIG
    }
}

/// The valid policies of the deepest level of a tree built from `path`,
/// sorted: each 6.1.3 (d) and 6.1.4 (b) step applied as `process` does,
/// with no constraint asked.
fn leaves(path: &[Cert]) -> Option<Vec<String>> {
    let mut tree = Some(Tree::new());
    let mut work = Work::within(MAX_POLICY_VISITS);
    let n = path.len();
    for (index, cert) in path.iter().enumerate() {
        let read = Read::of(index, &cert.view()).unwrap();
        tree = match (tree, &read.policies) {
            (Some(mut t), Some(p)) => {
                t.add_level(p, true, &mut work).unwrap();
                t.alive()
            }
            _ => None,
        };
        if let (Some(m), true) = (&read.mappings, index + 1 < n)
            && let Some(mut t) = tree.take()
        {
            t.map(m, true, &mut work).unwrap();
            tree = t.alive();
        }
        tree.as_ref()?;
    }
    let tree = tree?;
    let mut names: Vec<String> = tree
        .deepest()
        .iter()
        .map(|node| dotted(node.valid_policy))
        .collect();
    names.sort();
    Some(names)
}

fn dotted(oid: &[u8]) -> String {
    let mut arcs = Vec::new();
    let mut arc = 0u64;
    for octet in oid {
        arc = (arc << 7) | u64::from(octet & 0x7f);
        if octet & 0x80 == 0 {
            if arcs.is_empty() {
                arcs.push(arc / 40);
                arcs.push(arc % 40);
            } else {
                arcs.push(arc);
            }
            arc = 0;
        }
    }
    arcs.iter()
        .map(|a| alloc::format!("{a}"))
        .collect::<Vec<_>>()
        .join(".")
}

#[test]
fn the_constants_are_the_rfc_oids() {
    assert_eq!(ANY_POLICY, oid(ANY).as_slice());
    assert_eq!(CERTIFICATE_POLICIES, oid("2.5.29.32").as_slice());
    assert_eq!(POLICY_MAPPINGS, oid("2.5.29.33").as_slice());
    assert_eq!(POLICY_CONSTRAINTS, oid("2.5.29.36").as_slice());
    assert_eq!(INHIBIT_ANY_POLICY, oid("2.5.29.54").as_slice());
    assert_eq!(CPS, oid("1.3.6.1.5.5.7.2.1").as_slice());
    assert_eq!(UNOTICE, oid("1.3.6.1.5.5.7.2.2").as_slice());
    for (extension, dotted) in [
        (PolicyExtension::CertificatePolicies, "2.5.29.32"),
        (PolicyExtension::PolicyMappings, "2.5.29.33"),
        (PolicyExtension::PolicyConstraints, "2.5.29.36"),
        (PolicyExtension::InhibitAnyPolicy, "2.5.29.54"),
    ] {
        assert_eq!(extension.oid(), dotted);
    }
}

/// 6.1.2 and 6.1.5: with no policy extension anywhere the tree goes NULL
/// at the first certificate, which only an explicit policy requirement
/// rejects.
#[test]
fn a_path_without_policies_needs_no_policy_unless_one_is_asked() {
    let path = [Cert::default(), Cert::default()];
    assert_eq!(rssig(&path), Ok(()));
    assert_eq!(run(&path, &explicit()), Err(PolicyFailure::NoValidPolicy));
    assert_eq!(rssig(&[]), Ok(()));
    assert_eq!(leaves(&path), None);
}

/// 6.1.3 (d)(1)(i) and (ii): a policy goes under the node expecting it, or
/// else under anyPolicy.
#[test]
fn a_policy_matches_its_expected_node_or_any_policy() {
    // Under the root's anyPolicy.
    assert_eq!(
        leaves(&[Cert::asserting(&[P1, P2])]),
        Some(vec![P1.into(), P2.into()])
    );
    // P1 then P1: matched by expectation; P2 below finds no anyPolicy node.
    assert_eq!(
        leaves(&[Cert::asserting(&[P1]), Cert::asserting(&[P1, P2])]),
        Some(vec![P1.into()])
    );
    // Under an anyPolicy node of the level above.
    assert_eq!(
        leaves(&[Cert::asserting(&[ANY]), Cert::asserting(&[P2])]),
        Some(vec![P2.into()])
    );
    // No match: (d)(3) prunes the whole tree.
    assert_eq!(
        leaves(&[Cert::asserting(&[P1]), Cert::asserting(&[P2])]),
        None
    );
}

/// 6.1.3 (d)(2): anyPolicy brings each expected policy that has no child,
/// anyPolicy included, and only while inhibit_anyPolicy allows it.
#[test]
fn any_policy_brings_every_expected_policy_without_a_child() {
    assert_eq!(
        leaves(&[Cert::asserting(&[P1, P2]), Cert::asserting(&[ANY, P1])]),
        Some(vec![P1.into(), P2.into()])
    );
    assert_eq!(
        leaves(&[Cert::asserting(&[ANY]), Cert::asserting(&[ANY])]),
        Some(vec![ANY.into()])
    );
    // inhibitAnyPolicy 0 in the first: the second's anyPolicy matches
    // nothing, and the tree goes.
    let path = [
        Cert::asserting(&[ANY]).inhibiting_any(0),
        Cert::asserting(&[ANY]),
    ];
    assert_eq!(rssig(&path), Ok(()));
    let required = [
        Cert::asserting(&[ANY])
            .inhibiting_any(0)
            .constrained(Some(0), None),
        Cert::asserting(&[ANY]),
    ];
    assert_eq!(rssig(&required), Err(PolicyFailure::NoValidPolicy));
    // A self-issued certificate that is not the last still uses anyPolicy.
    let self_issued = [
        Cert::asserting(&[ANY])
            .inhibiting_any(0)
            .constrained(Some(0), None),
        Cert::asserting(&[ANY]).self_issued(),
        Cert::asserting(&[P1]),
    ];
    assert_eq!(rssig(&self_issued), Ok(()));
    // The input inhibits it from the start; a self-issued last certificate
    // is no exception.
    let inputs = PolicyInputs {
        any_policy_inhibit: true,
        explicit_policy: true,
        ..PolicyInputs::RSSIG
    };
    assert_eq!(
        run(&[Cert::asserting(&[ANY]).self_issued()], &inputs),
        Err(PolicyFailure::NoValidPolicy)
    );
    assert_eq!(run(&[Cert::asserting(&[P1])], &inputs), Ok(()));
}

/// 6.1.4 (h) and (j): a count drops at each certificate that is not
/// self-issued, and an extension lowers it, never raises it.
#[test]
fn inhibit_any_policy_counts_certificates_that_are_not_self_issued() {
    let path = |skip_count: u8, middle_self_issued: bool| {
        let mut middle = Cert::asserting(&[ANY]);
        if middle_self_issued {
            middle = middle.self_issued();
        }
        [
            Cert::asserting(&[ANY])
                .inhibiting_any(skip_count)
                .constrained(Some(0), None),
            middle,
            Cert::asserting(&[ANY]),
        ]
    };
    assert_eq!(rssig(&path(1, false)), Err(PolicyFailure::NoValidPolicy));
    assert_eq!(rssig(&path(2, false)), Ok(()));
    assert_eq!(rssig(&path(1, true)), Ok(()));
    // A later, larger value does not raise it.
    let raised = [
        Cert::asserting(&[ANY])
            .inhibiting_any(0)
            .constrained(Some(0), None),
        Cert::asserting(&[ANY]).inhibiting_any(5),
        Cert::asserting(&[ANY]),
    ];
    assert_eq!(rssig(&raised), Err(PolicyFailure::NoValidPolicy));
}

/// 6.1.3 (e) and (f), 6.1.4 (i), 6.1.5 (a) and (b): requireExplicitPolicy.
#[test]
fn require_explicit_policy_counts_down_to_the_certificate_that_needs_a_policy() {
    // 0 in the first: the second needs a policy.
    let need = |second: Cert| [Cert::asserting(&[P1]).constrained(Some(0), None), second];
    assert_eq!(
        rssig(&need(Cert::default())),
        Err(PolicyFailure::NoValidPolicy)
    );
    assert_eq!(rssig(&need(Cert::asserting(&[P1]))), Ok(()));
    assert_eq!(
        rssig(&need(Cert::asserting(&[P2]))),
        Err(PolicyFailure::NoValidPolicy)
    );
    // 1 in the first of three: the third needs one, the second does not.
    let skip_one = |third: Cert| {
        [
            Cert::asserting(&[P1]).constrained(Some(1), None),
            Cert::asserting(&[P1]),
            third,
        ]
    };
    assert_eq!(
        rssig(&skip_one(Cert::default())),
        Err(PolicyFailure::NoValidPolicy)
    );
    assert_eq!(rssig(&skip_one(Cert::asserting(&[P1]))), Ok(()));
    let middle_without = [
        Cert::asserting(&[P1]).constrained(Some(2), None),
        Cert::default(),
        Cert::default(),
    ];
    assert_eq!(rssig(&middle_without), Err(PolicyFailure::NoValidPolicy));
    // Self-issued certificates do not count down: as `middle_without`, but
    // with its second certificate self-issued.
    let self_issued = [
        Cert::asserting(&[P1]).constrained(Some(2), None),
        Cert::default().self_issued(),
        Cert::default(),
    ];
    assert_eq!(rssig(&self_issued), Ok(()));
    // A later, larger value does not raise it.
    let raised = [
        Cert::asserting(&[P1]).constrained(Some(0), None),
        Cert::asserting(&[P1]).constrained(Some(9), None),
        Cert::default(),
    ];
    assert_eq!(rssig(&raised), Err(PolicyFailure::NoValidPolicy));
    // 6.1.5 (b): the signer's own requireExplicitPolicy 0; another value of
    // its own does nothing, and 6.1.5 (a) counts the signer itself.
    assert_eq!(
        rssig(&[Cert::default().constrained(Some(0), None)]),
        Err(PolicyFailure::NoValidPolicy)
    );
    assert_eq!(rssig(&[Cert::default().constrained(Some(1), None)]), Ok(()));
    assert_eq!(
        rssig(&[Cert::asserting(&[P1]).constrained(Some(0), None)]),
        Ok(())
    );
    let last_counts = [
        Cert::asserting(&[P1]).constrained(Some(1), None),
        Cert::default(),
    ];
    assert_eq!(rssig(&last_counts), Err(PolicyFailure::NoValidPolicy));
    // The input requires one from the start.
    assert_eq!(run(&[Cert::asserting(&[P1])], &explicit()), Ok(()));
}

/// 6.1.4 (b)(1): a mapping sets the expected policies of the mapped node,
/// or adds the mapped policy under anyPolicy.
#[test]
fn a_mapping_sets_what_the_next_certificate_must_assert() {
    assert_eq!(
        leaves(&[
            Cert::asserting(&[P1]).mapping(&[(P1, P2), (P1, P3)]),
            Cert::asserting(&[P2, P3, P1]),
        ]),
        Some(vec![P2.into(), P3.into()])
    );
    // P1 is mapped though only anyPolicy was asserted.
    assert_eq!(
        leaves(&[
            Cert::asserting(&[ANY]).mapping(&[(P1, P2)]),
            Cert::asserting(&[P2]),
        ]),
        Some(vec![P2.into()])
    );
    // Neither the policy nor anyPolicy: nothing to map.
    assert_eq!(
        leaves(&[
            Cert::asserting(&[P3]).mapping(&[(P1, P2)]),
            Cert::asserting(&[P3]),
        ]),
        Some(vec![P3.into()])
    );
    // The signer's own mappings are not applied (6.1.4 is for 1..n-1).
    assert_eq!(
        rssig(&[Cert::asserting(&[P1]).mapping(&[(ANY, P2)])]),
        Ok(())
    );
    // Required: the next certificate must assert the mapped policy.
    let need = |second: &[&str]| {
        [
            Cert::asserting(&[P1])
                .mapping(&[(P1, P2)])
                .constrained(Some(0), None),
            Cert::asserting(second),
        ]
    };
    assert_eq!(rssig(&need(&[P2])), Ok(()));
    assert_eq!(rssig(&need(&[P1])), Err(PolicyFailure::NoValidPolicy));
}

/// 6.1.4 (b)(2) and (i): with policy_mapping 0 a mapped policy is deleted
/// instead.
#[test]
fn an_inhibited_mapping_deletes_the_mapped_policy() {
    let path = |inhibit: u8, first_self_issued: bool| {
        let mut first = Cert::asserting(&[P1, P3]).constrained(Some(0), Some(inhibit));
        if first_self_issued {
            first = first.self_issued();
        }
        [
            first,
            Cert::asserting(&[P1, P3]).mapping(&[(P1, P2)]),
            Cert::asserting(&[P2]),
        ]
    };
    assert_eq!(rssig(&path(1, false)), Ok(()));
    assert_eq!(rssig(&path(0, false)), Err(PolicyFailure::NoValidPolicy));
    // P3 survives the deletion of P1, so only the third certificate fails.
    let survives = [
        Cert::asserting(&[P1, P3]).constrained(Some(0), Some(0)),
        Cert::asserting(&[P1, P3]).mapping(&[(P1, P2)]),
        Cert::asserting(&[P3]),
    ];
    assert_eq!(rssig(&survives), Ok(()));
    // The input inhibits mapping from the start.
    let inputs = PolicyInputs {
        policy_mapping_inhibit: true,
        explicit_policy: true,
        ..PolicyInputs::RSSIG
    };
    let mapped = [
        Cert::asserting(&[P1]).mapping(&[(P1, P2)]),
        Cert::asserting(&[P2]),
    ];
    assert_eq!(run(&mapped, &inputs), Err(PolicyFailure::NoValidPolicy));
    assert_eq!(rssig(&mapped), Ok(()));
    // Self-issued certificates do not count the mapping inhibition down.
    let counted = [
        Cert::asserting(&[P1])
            .constrained(Some(0), Some(1))
            .self_issued(),
        Cert::asserting(&[P1]).mapping(&[(P1, P2)]),
        Cert::asserting(&[P2]),
    ];
    assert_eq!(rssig(&counted), Ok(()));
}

/// 6.1.4 (b) has no tree to map once it is NULL.
#[test]
fn a_mapping_after_the_tree_is_null_maps_nothing() {
    let path = [Cert::default().mapping(&[(P1, P2)]), Cert::asserting(&[P2])];
    assert_eq!(rssig(&path), Ok(()));
}

/// 6.1.4 (a): anyPolicy may not be mapped from or to, whatever the tree.
#[test]
fn any_policy_may_not_be_mapped() {
    for pair in [(ANY, P2), (P1, ANY)] {
        let path = [
            Cert::default(),
            Cert::asserting(&[P1]).mapping(&[pair]),
            Cert::default(),
        ];
        assert_eq!(
            rssig(&path),
            Err(PolicyFailure::AnyPolicyMapped { index: 1 })
        );
    }
}

/// 6.1.5 (g): the tree meets the user-initial-policy-set.
#[test]
fn the_initial_policy_set_meets_the_tree() {
    let set_1 = [oid(P1)];
    let set_1: Vec<&[u8]> = set_1.iter().map(Vec::as_slice).collect();
    fn with<'a>(set: &'a [&'a [u8]], path: &'a [Cert]) -> Result<(), PolicyFailure> {
        run(
            path,
            &PolicyInputs {
                initial_policy_set: Some(set),
                explicit_policy: true,
                ..PolicyInputs::RSSIG
            },
        )
    }
    let only_1 = |path: &[Cert]| with(&set_1, path);
    // (iii) 2: P2 leaves; P1 stays.
    assert_eq!(only_1(&[Cert::asserting(&[P1, P2])]), Ok(()));
    assert_eq!(
        only_1(&[Cert::asserting(&[P2])]),
        Err(PolicyFailure::NoValidPolicy)
    );
    // (iii) 3: an anyPolicy leaf stands for P1.
    assert_eq!(only_1(&[Cert::asserting(&[ANY])]), Ok(()));
    assert_eq!(
        only_1(&[Cert::asserting(&[ANY]), Cert::asserting(&[ANY])]),
        Ok(())
    );
    // A policy below a mapped node is not judged against the set: only
    // nodes whose parent is anyPolicy are (iii) 1.
    assert_eq!(
        only_1(&[
            Cert::asserting(&[P1]).mapping(&[(P1, P2)]),
            Cert::asserting(&[P2]),
        ]),
        Ok(())
    );
    // The anyPolicy leaf is replaced by nothing when P1 is already there.
    assert_eq!(
        only_1(&[Cert::asserting(&[P1, ANY]), Cert::asserting(&[ANY])]),
        Ok(())
    );
    // (i): a NULL tree stays NULL.
    assert_eq!(
        only_1(&[Cert::default()]),
        Err(PolicyFailure::NoValidPolicy)
    );
    // A NULL tree meets nothing, and decides nothing when none is required.
    let not_explicit = PolicyInputs {
        initial_policy_set: Some(&set_1),
        ..PolicyInputs::RSSIG
    };
    assert_eq!(run(&[Cert::default()], &not_explicit), Ok(()));
    // Not required: the intersection decides nothing.
    let not_required = [oid(P3)];
    let not_required: Vec<&[u8]> = not_required.iter().map(Vec::as_slice).collect();
    assert_eq!(
        run(
            &[Cert::asserting(&[P1])],
            &PolicyInputs {
                initial_policy_set: Some(&not_required),
                ..PolicyInputs::RSSIG
            }
        ),
        Ok(())
    );
    // (ii): a set holding anyPolicy is any-policy.
    let any = [oid(ANY), oid(P3)];
    let any: Vec<&[u8]> = any.iter().map(Vec::as_slice).collect();
    assert_eq!(with(&any, &[Cert::asserting(&[P1])]), Ok(()));
}

/// A tree that outgrows its node cap, and one that does not, by one; and the
/// visit cap.
#[test]
fn the_tree_is_bounded() {
    let fanned = |count: usize| {
        let subjects: Vec<String> = (0..count).map(|i| alloc::format!("1.2.4.{i}")).collect();
        let pairs: Vec<(&str, &str)> = subjects.iter().map(|s| (P1, s.as_str())).collect();
        [
            Cert::asserting(&[P1]).mapping(&pairs),
            Cert::asserting(&[ANY]),
        ]
    };
    // The root, P1 and one node for each mapped policy.
    assert_eq!(rssig(&fanned(MAX_POLICY_NODES - 2)), Ok(()));
    assert_eq!(
        rssig(&fanned(MAX_POLICY_NODES - 1)),
        Err(PolicyFailure::TreeTooLarge)
    );
    // Exponential growth: each certificate maps every policy to two, and
    // the next asserts anyPolicy.
    let doubling: Vec<Cert> = (0..12)
        .map(|_| {
            Cert::asserting(&[ANY]).mapping(&[
                (P1, P2),
                (P1, P3),
                (P2, P1),
                (P2, P3),
                (P3, P1),
                (P3, P2),
            ])
        })
        .collect();
    let mut start = vec![Cert::asserting(&[P1, P2, P3])];
    start.extend(doubling);
    assert_eq!(rssig(&start), Err(PolicyFailure::TreeTooLarge));
    // Many policies against a wide level: visits, not nodes.
    let many: Vec<String> = (0..400).map(|i| alloc::format!("1.2.5.{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let wide: Vec<String> = (0..300).map(|i| alloc::format!("1.2.6.{i}")).collect();
    let wide: Vec<&str> = wide.iter().map(String::as_str).collect();
    let path = [Cert::asserting(&wide), Cert::asserting(&many)];
    assert_eq!(rssig(&path), Err(PolicyFailure::TreeTooLarge));
    // Deleting the mapped policies where mapping is inhibited is counted
    // too: 400 mappings, none of them present, against a level of 200, so
    // 80,000 steps beside the 40,000 the second level takes.
    let wide: Vec<String> = (0..200).map(|i| alloc::format!("1.2.7.{i}")).collect();
    let wide: Vec<&str> = wide.iter().map(String::as_str).collect();
    let absent: Vec<String> = (0..400).map(|i| alloc::format!("1.2.8.{i}")).collect();
    let pairs: Vec<(&str, &str)> = absent.iter().map(|p| (p.as_str(), P1)).collect();
    let inhibited = [
        Cert::asserting(&wide).constrained(None, Some(0)),
        Cert::asserting(&wide).mapping(&pairs),
        Cert::default(),
    ];
    assert_eq!(rssig(&inhibited), Err(PolicyFailure::TreeTooLarge));
    let mut work = Work::within(MAX_POLICY_VISITS);
    assert_eq!(work.visit(MAX_POLICY_VISITS), Ok(()));
    assert_eq!(work.visit(1), Err(PolicyFailure::TreeTooLarge));
    assert_eq!(work.visit(usize::MAX), Err(PolicyFailure::TreeTooLarge));
}

/// PATH-029: the steps are bounded per search. The trees of one search's
/// candidate paths share [`MAX_POLICY_VISITS`]: each tree's steps are added
/// to what the search spent, and a tree that would pass what is left fails,
/// as does every later one that takes a step, however small, also once a
/// tree used exactly what was left. One that takes none is not failed by the
/// count.
#[test]
fn the_trees_of_one_search_share_the_step_cap() {
    let wide: Vec<String> = (0..200).map(|i| alloc::format!("1.2.7.{i}")).collect();
    let wide: Vec<&str> = wide.iter().map(String::as_str).collect();
    let heavy = [Cert::asserting(&wide), Cert::asserting(&wide)];
    let heavy: Vec<_> = heavy.iter().map(Cert::view).collect();
    let small = [Cert::asserting(&[P1])];
    let small: Vec<_> = small.iter().map(Cert::view).collect();
    let (alone, _, steps) = process_counted(&heavy, &PolicyInputs::RSSIG);
    assert_eq!(alone, Ok(()));
    assert!(steps > MAX_POLICY_VISITS / 3 && steps <= MAX_POLICY_VISITS / 2);
    // Twice fits; a third time does not, and nothing fits after it.
    let mut spent = 0;
    for _ in 0..2 {
        assert_eq!(
            process_within(&heavy, &PolicyInputs::RSSIG, &mut spent, &|_| true),
            Ok(())
        );
    }
    assert_eq!(spent, 2 * steps);
    assert_eq!(
        process_within(&heavy, &PolicyInputs::RSSIG, &mut spent, &|_| true),
        Err(PolicyFailure::TreeTooLarge)
    );
    assert!(spent > MAX_POLICY_VISITS);
    assert_eq!(
        process_within(&small, &PolicyInputs::RSSIG, &mut spent, &|_| true),
        Err(PolicyFailure::TreeTooLarge)
    );
    // A path whose top certificate asserts no policy takes no step, and so
    // is not failed by a spent count.
    let none = [Cert::default(), Cert::asserting(&[P1])];
    let none: Vec<_> = none.iter().map(Cert::view).collect();
    let before = spent;
    assert_eq!(
        process_within(&none, &PolicyInputs::RSSIG, &mut spent, &|_| true),
        Ok(())
    );
    assert_eq!(spent, before);
    // A search with exactly the small tree's steps left still passes it.
    let (_, _, small_steps) = process_counted(&small, &PolicyInputs::RSSIG);
    let mut spent = MAX_POLICY_VISITS - small_steps;
    assert_eq!(
        process_within(&small, &PolicyInputs::RSSIG, &mut spent, &|_| true),
        Ok(())
    );
    assert_eq!(spent, MAX_POLICY_VISITS);
    // The count is spent: the next tree that takes a step fails, though no
    // tree ran out.
    assert_eq!(
        process_within(&small, &PolicyInputs::RSSIG, &mut spent, &|_| true),
        Err(PolicyFailure::TreeTooLarge)
    );
    let mut spent = MAX_POLICY_VISITS - small_steps + 1;
    assert_eq!(
        process_within(&small, &PolicyInputs::RSSIG, &mut spent, &|_| true),
        Err(PolicyFailure::TreeTooLarge)
    );
}

/// LIMIT-001: the budget is charged only for steps the search's own cap
/// admits: over a search's trees the meter sees at most `MAX_POLICY_VISITS`,
/// the batch that would pass it and every tree after the cap is spent are
/// not charged.
#[test]
fn the_meter_is_charged_only_for_steps_the_cap_admits() {
    use core::cell::Cell;
    let wide: Vec<String> = (0..200).map(|i| alloc::format!("1.2.7.{i}")).collect();
    let wide: Vec<&str> = wide.iter().map(String::as_str).collect();
    let heavy = [Cert::asserting(&wide), Cert::asserting(&wide)];
    let heavy: Vec<_> = heavy.iter().map(Cert::view).collect();
    let charged = Cell::new(0usize);
    let meter = |steps: usize| {
        charged.set(charged.get() + steps);
        true
    };
    let mut spent = 0;
    for _ in 0..3 {
        let _ = process_within(&heavy, &PolicyInputs::RSSIG, &mut spent, &meter);
    }
    assert!(spent > MAX_POLICY_VISITS);
    assert!(charged.get() <= MAX_POLICY_VISITS);
    // With the count spent, a tree is charged nothing.
    let before = charged.get();
    let _ = process_within(&heavy, &PolicyInputs::RSSIG, &mut spent, &meter);
    assert_eq!(charged.get(), before);
}

/// Pruning (6.1.3 (d)(3)): a node left without children goes, up to the
/// root, and the levels' parents are renumbered.
#[test]
fn pruning_renumbers_the_parents_of_the_nodes_left() {
    let path = [
        Cert::asserting(&[P1, P2, P3]),
        Cert::asserting(&[P3, P2]),
        Cert::asserting(&[P3]),
    ];
    let mut tree = Tree::new();
    let mut work = Work::within(MAX_POLICY_VISITS);
    for (index, cert) in path.iter().enumerate() {
        let read = Read::of(index, &cert.view()).unwrap();
        tree.add_level(read.policies.as_ref().unwrap(), true, &mut work)
            .unwrap();
    }
    let shape: Vec<Vec<(String, usize)>> = tree
        .levels
        .iter()
        .map(|level| {
            level
                .iter()
                .map(|node| (dotted(node.valid_policy), node.parent))
                .collect()
        })
        .collect();
    assert_eq!(
        shape,
        vec![
            vec![(ANY.into(), 0)],
            vec![(P3.into(), 0)],
            vec![(P3.into(), 0)],
            vec![(P3.into(), 0)],
        ]
    );
    // A tree emptied at the root is NULL.
    assert!(
        Tree {
            levels: vec![vec![]]
        }
        .alive()
        .is_none()
    );
    assert!(Tree { levels: vec![] }.deepest().is_empty());
}

/// Every policy extension that does not decode fails the path at its
/// certificate (PATH-028), before any processing.
#[test]
fn a_policy_extension_that_does_not_decode_fails_the_path() {
    let cps = |qualifier: Vec<u8>| {
        seq(&[seq(&[
            oid_tlv(P1),
            seq(&[seq(&[oid_tlv("1.3.6.1.5.5.7.2.1"), qualifier])]),
        ])])
    };
    let notice = |notice: Vec<u8>| {
        seq(&[seq(&[
            oid_tlv(P1),
            seq(&[seq(&[oid_tlv("1.3.6.1.5.5.7.2.2"), notice])]),
        ])])
    };
    let other = |parts: &[Vec<u8>]| {
        let mut info = vec![oid_tlv("1.2.9")];
        info.extend_from_slice(parts);
        seq(&[seq(&[oid_tlv(P1), seq(&[seq(&info)])])])
    };
    let text = tlv(0x0c, "text".as_bytes());
    let reference = seq(&[tlv(0x16, b"org"), seq(&[tlv(2, &[1]), tlv(2, &[0xff])])]);
    let good: Vec<Vec<u8>> = vec![
        policies(&[P1, ANY]),
        // An empty qualifier list, as OpenSSL reads it.
        seq(&[seq(&[oid_tlv(P1), seq(&[])])]),
        // Strings are read by their type, not their characters, as OpenSSL
        // reads them: a CPS with an octet above 0x7f, a VisibleString with
        // a control or Latin-1 octet, a UTF8String that is not UTF-8.
        cps(tlv(0x16, &[0x80])),
        notice(seq(&[tlv(0x1a, &[0x7f, 0xe9])])),
        notice(seq(&[tlv(0x0c, &[0xff])])),
        // Any other qualifier, with a tag in the high-tag-number form
        // ([APPLICATION 31], and [APPLICATION 200] in two octets).
        other(&[vec![0x5f, 0x1f, 0x00]]),
        other(&[vec![0x5f, 0x81, 0x48, 0x01, 0x07]]),
        other(&[vec![0x5f, 0x87, 0xff, 0xff, 0xff, 0x7f, 0x00]]),
        // Any other qualifier of a universal type, valid for it.
        other(&[tlv(0x01, &[0xff])]),
        other(&[tlv(0x02, &[0x00, 0x80])]),
        other(&[tlv(0x0a, &[0x01])]),
        other(&[oid_tlv("1.2.3")]),
        other(&[tlv(0x1e, &[0, b'a'])]),
        other(&[tlv(0x30, &[])]),
        other(&[tlv(0x31, &[])]),
        other(&[tlv(0x28, &[0x06, 0x01, 0x2a])]),
        other(&[tlv(0x28, &[0x30, 0x03, 0x02, 0x01, 0x01])]),
        other(&[tlv(0x2b, &[])]),
        other(&[tlv(0x3d, &[])]),
        other(&[tlv(0x0c, &[0xff])]),
        other(&[tlv(0x03, &[0x07, 0x80])]),
        other(&[tlv(0x1c, &[0, 0, 0, b'a'])]),
        other(&[tlv(0x17, b"491231235959Z")]),
        other(&[tlv(0x18, b"20491231235959Z")]),
        other(&[tlv(0x04, &[0xff])]),
        // Another class, any form.
        other(&[tlv(0xa0, &[0x05])]),
        other(&[tlv(0x81, &[])]),
        cps(tlv(0x16, b"https://cps.invalid/")),
        notice(seq(&[])),
        notice(seq(core::slice::from_ref(&reference))),
        notice(seq(core::slice::from_ref(&text))),
        notice(seq(&[reference.clone(), text.clone()])),
        notice(seq(&[tlv(0x1a, b"visible")])),
        notice(seq(&[tlv(0x1e, &[0, b'b'])])),
        notice(seq(&[tlv(0x16, b"ia5")])),
        other(&[tlv(0x05, &[])]),
        // A long OID, and a long form length.
        policies(&["1.2.840.113549.1.9.16.2.47.12345678901234"]),
        seq(&[seq(&[
            oid_tlv(P1),
            seq(&[seq(&[oid_tlv("1.2.9"), tlv(4, &[0; 200])])]),
        ])]),
    ];
    for value in &good {
        assert_eq!(
            decodes(CERTIFICATE_POLICIES, value),
            Some(true),
            "{value:02x?}"
        );
    }
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x30],
        vec![0x30, 0x00],
        vec![0x30, 0x02, 0x05, 0x00],
        vec![0x31, 0x00],
        [policies(&[P1]), vec![0]].concat(),
        // A PolicyInformation with something after its qualifiers.
        seq(&[seq(&[
            oid_tlv(P1),
            seq(&[seq(&[oid_tlv("1.2.9"), tlv(5, &[])])]),
            tlv(5, &[]),
        ])]),
        // Qualifiers that are not PolicyQualifierInfo.
        seq(&[seq(&[oid_tlv(P1), seq(&[tlv(2, &[1])])])]),
        // A CPS that is not an IA5String, or cut short.
        cps(tlv(0x0c, b"https://cps.invalid/")),
        cps(tlv(0x16, b"a")[..2].to_vec()),
        // A notice that is not a UserNotice.
        notice(tlv(0x16, b"text")),
        notice(seq(&[text.clone(), text.clone()])),
        notice(seq(&[seq(&[tlv(0x16, b"org")])])),
        notice(seq(&[seq(&[tlv(0x16, b"org"), seq(&[]), seq(&[])])])),
        notice(seq(&[seq(&[tlv(0x16, b"org"), seq(&[tlv(2, &[0, 1])])])])),
        notice(seq(&[seq(&[tlv(0x16, b"org"), seq(&[tlv(2, &[])])])])),
        notice(seq(&[seq(&[
            tlv(0x16, b"org"),
            seq(&[tlv(2, &[0xff, 0x80])]),
        ])])),
        notice(seq(&[seq(&[tlv(0x04, b"org"), seq(&[])])])),
        // A BMPString of half a character.
        notice(seq(&[tlv(0x1e, &[0])])),
        // A qualifier missing, or two.
        other(&[]),
        other(&[tlv(5, &[]), tlv(5, &[])]),
        // Not OIDs.
        seq(&[seq(&[tlv(6, &[])])]),
        seq(&[seq(&[tlv(6, &[0x80, 0x01])])]),
        seq(&[seq(&[tlv(6, &[0x2a, 0x81])])]),
        seq(&[seq(&[tlv(6, &[0x2a, 0x01, 0x80, 0x01])])]),
        // A high tag number not in its shortest form, below 31, cut short,
        // or past 32 bits.
        other(&[vec![0x5f, 0x80, 0x1f, 0x00]]),
        other(&[vec![0x5f, 0x1e, 0x00]]),
        other(&[vec![0x5f, 0x81]]),
        other(&[vec![0x5f, 0x8f, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00]]),
        // Past 31 bits: 2^31.
        other(&[vec![0x5f, 0x88, 0x80, 0x80, 0x80, 0x00, 0x00]]),
        // Any other qualifier of a universal type not valid for it, or in
        // the wrong form.
        other(&[tlv(0x01, &[0x01, 0x02])]),
        other(&[tlv(0x05, &[0x00])]),
        other(&[tlv(0x02, &[0x00, 0x01])]),
        other(&[tlv(0x0a, &[])]),
        other(&[tlv(0x06, &[0x80, 0x01])]),
        other(&[tlv(0x1e, &[0])]),
        // Constructed: types that are only primitive, and strings, which
        // DER encodes primitive.
        other(&[tlv(0x21, &[])]),
        other(&[tlv(0x22, &[])]),
        other(&[tlv(0x25, &[])]),
        other(&[tlv(0x26, &[])]),
        other(&[tlv(0x2a, &[])]),
        other(&[tlv(0x24, &[0x04, 0x01, 0xff])]),
        other(&[tlv(0x3e, &[0x1e, 0x01, 0x61])]),
        // Primitive: a SEQUENCE or SET.
        other(&[tlv(0x10, &[])]),
        other(&[tlv(0x11, &[])]),
        other(&[tlv(0x08, &[])]),
        other(&[tlv(0x0b, &[])]),
        other(&[tlv(0x1d, &[])]),
        // Constructed EXTERNAL, CHARACTER STRING or EMBEDDED PDV of
        // elements that do not read, or nested past five levels; an
        // end-of-contents marker, alone or inside.
        other(&[tlv(0x28, &[0xff])]),
        other(&[tlv(0x3d, &[0x04])]),
        other(&[tlv(0x2b, &[0x00, 0x00])]),
        other(&[tlv(
            0x28,
            &tlv(
                0x30,
                &tlv(0x30, &tlv(0x30, &tlv(0x30, &tlv(0x30, &tlv(0x30, &[]))))),
            ),
        )]),
        other(&[tlv(0x00, &[])]),
        // An empty BIT STRING, or more than 7 unused bits; a UniversalString
        // of part of a character; times too short.
        other(&[tlv(0x03, &[])]),
        other(&[tlv(0x03, &[0x08, 0x00])]),
        other(&[tlv(0x1c, &[0, 0, b'a'])]),
        other(&[tlv(0x17, b"4912312359Z")]),
        other(&[tlv(0x18, b"204912312359Z")]),
        // Lengths: a high tag where a SEQUENCE belongs, indefinite, long
        // form not shortest, too long, a leading zero octet, more octets than
        // there are.
        vec![0x3f, 0x00],
        vec![0x30, 0x80, 0x00, 0x00],
        vec![0x30, 0x81, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2a],
        vec![0x30, 0x85, 0, 0, 0, 0, 1],
        vec![0x30, 0x82, 0x00, 0x80],
        vec![0x30, 0x81, 0x80],
        // A policy named twice, anyPolicy included, with qualifiers or not,
        // apart or together (RFC 5280 section 4.2.1.4; PATH-028).
        policies(&[P1, P1]),
        policies(&[ANY, ANY]),
        policies(&[P1, ANY, P2, P1]),
        seq(&[
            seq(&[oid_tlv(P1)]),
            seq(&[
                oid_tlv(P1),
                seq(&[seq(&[
                    oid_tlv("1.3.6.1.5.5.7.2.1"),
                    tlv(0x16, b"https://cps.invalid/"),
                ])]),
            ]),
        ]),
    ];
    for value in &bad {
        assert_eq!(
            decodes(CERTIFICATE_POLICIES, value),
            Some(false),
            "{value:02x?}"
        );
    }
    // The message names the rule a value that is DER of its type breaks,
    // and that only for such a value (PATH-028); a value read decodes.
    let twice = Some("names a policy twice");
    let empty = Some("is an empty SEQUENCE");
    let undecoded = Some(DOES_NOT_DECODE);
    for (oid, value, words) in [
        (CERTIFICATE_POLICIES, policies(&[P1, P1]), twice),
        (CERTIFICATE_POLICIES, policies(&[ANY, P1, ANY]), twice),
        (CERTIFICATE_POLICIES, policies(&[P1, P2]), None),
        (CERTIFICATE_POLICIES, vec![0x30, 0x00], undecoded),
        (
            CERTIFICATE_POLICIES,
            [policies(&[P1, P1]), vec![0]].concat(),
            undecoded,
        ),
        (POLICY_CONSTRAINTS, constraints(None, None), empty),
        (POLICY_CONSTRAINTS, constraints(Some(0), None), None),
        (POLICY_CONSTRAINTS, seq(&[tlv(0x80, &[])]), undecoded),
        (POLICY_MAPPINGS, mappings(&[(P1, P2)]), None),
        (POLICY_MAPPINGS, seq(&[]), undecoded),
        (INHIBIT_ANY_POLICY, skip(0), None),
        (INHIBIT_ANY_POLICY, vec![], undecoded),
    ] {
        assert_eq!(defect(oid, &value), Some(words), "{value:02x?}");
    }
    assert_eq!(defect(&oid("2.5.29.15"), &[]), None);
    // The repeat fails the path in an issuer and in the signer, whose
    // certificatePolicies is processed (section 6.1.3 (d)), as OpenSSL
    // 3a3f1356 marks either certificate's policies invalid
    // (`pcy_cache.c:48-59`).
    let repeated = Cert {
        policies: Some(policies(&[P1, P1])),
        ..Cert::default()
    };
    for (path, index) in [
        (vec![repeated.clone(), Cert::default()], 0),
        (vec![Cert::default(), repeated.clone()], 1),
    ] {
        assert_eq!(
            rssig(&path),
            Err(PolicyFailure::Malformed {
                index,
                extension: PolicyExtension::CertificatePolicies
            })
        );
    }
    assert_eq!(
        decodes(POLICY_MAPPINGS, &mappings(&[(P1, P2), (P1, P3)])),
        Some(true)
    );
    for value in [
        seq(&[]),
        seq(&[seq(&[oid_tlv(P1)])]),
        seq(&[seq(&[oid_tlv(P1), oid_tlv(P2), oid_tlv(P3)])]),
        tlv(0x31, &[]),
    ] {
        assert_eq!(
            decodes(POLICY_MAPPINGS, &value),
            Some(false),
            "{value:02x?}"
        );
    }
    for value in [
        constraints(Some(3), None),
        constraints(None, Some(3)),
        constraints(Some(0), Some(1)),
        seq(&[tlv(0x80, &[0x00, 0x80])]),
        seq(&[tlv(0x80, &[0x7f; 12])]),
    ] {
        assert_eq!(
            decodes(POLICY_CONSTRAINTS, &value),
            Some(true),
            "{value:02x?}"
        );
    }
    for value in [
        // Empty: neither field (RFC 5280 section 4.2.1.11).
        constraints(None, None),
        seq(&[tlv(0x81, &[1]), tlv(0x80, &[1])]),
        seq(&[tlv(0x80, &[0xff])]),
        seq(&[tlv(0x80, &[0x00, 0x01])]),
        seq(&[tlv(0x80, &[])]),
        seq(&[tlv(0x82, &[1])]),
        seq(&[tlv(0x02, &[1])]),
    ] {
        assert_eq!(
            decodes(POLICY_CONSTRAINTS, &value),
            Some(false),
            "{value:02x?}"
        );
    }
    assert_eq!(decodes(INHIBIT_ANY_POLICY, &skip(2)), Some(true));
    for value in [
        tlv(2, &[0x80]),
        [skip(1), skip(1)].concat(),
        tlv(0x80, &[1]),
        vec![],
    ] {
        assert_eq!(
            decodes(INHIBIT_ANY_POLICY, &value),
            Some(false),
            "{value:02x?}"
        );
    }
    assert_eq!(decodes(&oid("2.5.29.15"), &[]), None);
    // A huge SkipCerts acts as no limit.
    let huge = Cert {
        constraints: Some(seq(&[tlv(0x80, &[0x7f; 12])])),
        ..Cert::default()
    };
    assert_eq!(rssig(&[huge.clone(), Cert::default()]), Ok(()));
    // The first certificate from the top whose extension does not decode,
    // and in it certificatePolicies, then policyMappings, policyConstraints,
    // inhibitAnyPolicy.
    let broken = vec![0x05, 0x00];
    let all = Cert {
        self_issued: false,
        policies: Some(broken.clone()),
        mappings: Some(broken.clone()),
        constraints: Some(broken.clone()),
        inhibit: Some(broken.clone()),
    };
    let mut path = vec![Cert::default(), all.clone()];
    for extension in [
        PolicyExtension::CertificatePolicies,
        PolicyExtension::PolicyMappings,
        PolicyExtension::PolicyConstraints,
        PolicyExtension::InhibitAnyPolicy,
    ] {
        assert_eq!(
            rssig(&path),
            Err(PolicyFailure::Malformed {
                index: 1,
                extension
            })
        );
        let cert = &mut path[1];
        match extension {
            PolicyExtension::CertificatePolicies => cert.policies = None,
            PolicyExtension::PolicyMappings => cert.mappings = None,
            PolicyExtension::PolicyConstraints => cert.constraints = None,
            PolicyExtension::InhibitAnyPolicy => cert.inhibit = None,
        }
    }
    assert_eq!(rssig(&path), Ok(()));
    // A later certificate's defect fails even after the tree is NULL.
    let late = [
        Cert::default(),
        Cert {
            policies: Some(broken),
            ..Cert::default()
        },
    ];
    assert_eq!(
        rssig(&late),
        Err(PolicyFailure::Malformed {
            index: 1,
            extension: PolicyExtension::CertificatePolicies
        })
    );
}

/// The intersection's own steps on a tree built by hand: a node under a
/// mapped node is kept whatever its policy; one deleted takes its subtree.
#[test]
fn the_intersection_deletes_a_subtree_with_its_node() {
    let set = [oid(P1)];
    let set: Vec<&[u8]> = set.iter().map(Vec::as_slice).collect();
    let p2 = oid(P2);
    let p1 = oid(P1);
    let mut tree = Tree::new();
    tree.levels.push(vec![Node::new(&p2, 0), Node::new(&p1, 0)]);
    tree.levels.push(vec![Node::new(&p2, 0), Node::new(&p1, 1)]);
    let mut work = Work::within(MAX_POLICY_VISITS);
    tree.intersect(&set, &mut work).unwrap();
    let kept: Vec<Vec<String>> = tree
        .levels
        .iter()
        .map(|level| level.iter().map(|n| dotted(n.valid_policy)).collect())
        .collect();
    assert_eq!(
        kept,
        vec![vec![String::from(ANY)], vec![P1.into()], vec![P1.into()]]
    );
}

/// LIB-T026: a log record names a failure by its `details.reason`, then the
/// extension its error names, never by the enum's `Debug` text.
#[test]
fn a_failure_is_written_by_its_reason_and_extension() {
    let written = |failure: PolicyFailure| failure.to_string();
    assert_eq!(written(PolicyFailure::NoValidPolicy), "no_valid_policy");
    assert_eq!(written(PolicyFailure::TreeTooLarge), "policy_tree_limit");
    assert_eq!(
        written(PolicyFailure::AnyPolicyMapped { index: 2 }),
        "any_policy_mapped: extension 2.5.29.33"
    );
    assert_eq!(
        written(PolicyFailure::Malformed {
            index: 1,
            extension: PolicyExtension::CertificatePolicies,
        }),
        "malformed_extension: extension 2.5.29.32"
    );
}
