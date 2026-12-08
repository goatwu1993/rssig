//! The test-only `harness::process_policies` (PATH-T039): rssig's RFC 5280
//! section 6.1 policy processing (PATH-027) on a path given as its
//! certificates' policy extensions, with each of the four inputs.
//!
//! The first octet holds the inputs and which certificates are self-issued:
//! bit 0 initial-explicit-policy, bit 1 initial-policy-mapping-inhibit, bit 2
//! initial-any-policy-inhibit, bit 3 an initial policy set of 1.2.3.4.1 and
//! 1.2.3.4.2 (any-policy otherwise), bits 4 to 7 the first four certificates
//! self-issued. The rest is split into DER objects by outer length, at most
//! 28: the k-th is extension k % 4 (certificatePolicies, policyMappings,
//! policyConstraints, inhibitAnyPolicy) of certificate k / 4, and a NULL
//! leaves it out. Asserts the tree never outgrows its caps (PATH-029,
//! CVE-2023-0464): a path that would fails instead.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rssig_engine::harness::{POLICY_TREE_CAPS, PolicyExtensions, PolicyInputs, process_policies};

/// Split `data` into DER objects by their outer length; a trailing object
/// that does not fit is passed on whole, for the decoder to reject.
fn objects(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while data.len() >= 2 && out.len() < 28 {
        let (header, len) = match data[1] {
            n if n < 0x80 => (2, usize::from(n)),
            0x81 if data.len() >= 3 => (3, usize::from(data[2])),
            0x82 if data.len() >= 4 => (4, usize::from(u16::from_be_bytes([data[2], data[3]]))),
            _ => break,
        };
        let end = (header + len).min(data.len());
        out.push(&data[..end]);
        data = &data[end..];
    }
    if !data.is_empty() && out.len() < 28 {
        out.push(data);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let objects = objects(rest);
    let count = objects.len().div_ceil(4).max(1);
    let mut path = vec![PolicyExtensions::default(); count];
    for (index, cert) in path.iter_mut().enumerate().take(4) {
        cert.self_issued = flags & (0x10 << index) != 0;
    }
    for (k, object) in objects.iter().enumerate() {
        // A NULL leaves the extension out.
        let value = (object.first() != Some(&0x05)).then_some(*object);
        let cert = &mut path[k / 4];
        match k % 4 {
            0 => cert.certificate_policies = value,
            1 => cert.policy_mappings = value,
            2 => cert.policy_constraints = value,
            _ => cert.inhibit_any_policy = value,
        }
    }
    let inputs = PolicyInputs {
        initial_policy_set: (flags & 0x08 != 0)
            .then(|| vec!["1.2.3.4.1".to_string(), "1.2.3.4.2".to_string()]),
        explicit_policy: flags & 0x01 != 0,
        policy_mapping_inhibit: flags & 0x02 != 0,
        any_policy_inhibit: flags & 0x04 != 0,
    };
    let outcome = process_policies(&path, &inputs);
    let (nodes, visits) = POLICY_TREE_CAPS;
    // The node cap is checked before each node is made, so it is never
    // passed; the step that passes the step cap ends the path at once.
    assert!(outcome.nodes <= nodes, "{} nodes", outcome.nodes);
    if outcome.visits > visits {
        assert_eq!(outcome.result, Err("TreeTooLarge".to_string()));
    }
});
