//! Certificate policy processing (PATH-T039): RFC 5280 section 6.1's
//! valid_policy_tree, explicit_policy, policy_mapping and inhibit_anyPolicy,
//! as a pure function of a path and the four policy inputs.
//!
//! rssig's check (`PathEvaluator::check` in `path_check.rs`) runs it on every
//! candidate path, with [`PolicyInputs::RSSIG`]: anyPolicy as the
//! user-initial-policy-set and no explicit policy, policy-mapping inhibition
//! or anyPolicy inhibition required (PATH-027). Nothing public takes other
//! inputs; the test-only chain harness does, for NIST PKITS.
//!
//! The tree is bounded ([`MAX_POLICY_NODES`], [`MAX_POLICY_VISITS`], PATH-029):
//! a policy tree can grow exponentially with the path (OpenSSL CVE-2023-0464).
//! The steps are bounded per search, not per tree: the trees of every
//! candidate path one search offers share [`MAX_POLICY_VISITS`]
//! ([`process_within`]).
//!
//! The qualifiers of a policy are decoded but not kept: nothing reports them,
//! and no result depends on them (RFC 5280 section 6.1.5 (g) keeps them only
//! for the output tree, which rssig does not report).
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

/// The most nodes one policy tree may hold, counted as they are created,
/// pruned or not (OpenSSL 3a3f1356 `crypto/x509/pcy_tree.c:17-26`,
/// `OPENSSL_POLICY_TREE_NODES_MAX`, checked at `pcy_node.c:66-68` before each
/// node is added: the fix of CVE-2023-0464 in OpenSSL 3.1.1 and 3.0.9). One
/// more fails the path ([`PolicyFailure::TreeTooLarge`]).
pub(crate) const MAX_POLICY_NODES: usize = 1000;

/// The most steps the policy trees of one path search may take together:
/// each policy of a certificate compared with a node, each expected policy
/// copied or checked, each node looked at while the tree is pruned or
/// intersected. It bounds the work the node cap does not: a certificate with
/// many policies against a wide level, and a search that offers many
/// candidate paths, each with its own tree. One more fails the path
/// ([`PolicyFailure::TreeTooLarge`]), and so every later candidate of the
/// search whose processing takes a step; one that takes none, whose first
/// certificate asserts no policy, is not failed by it, and is judged by the
/// other rules as on a fresh count.
pub(crate) const MAX_POLICY_VISITS: usize = 100_000;

/// anyPolicy, 2.5.29.32.0, as OID content octets.
pub(crate) const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

/// The policy extensions, as OID content octets: certificatePolicies,
/// policyMappings, policyConstraints and inhibitAnyPolicy.
pub(crate) const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
pub(crate) const POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 0x21];
pub(crate) const POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x24];
pub(crate) const INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x36];

/// id-qt-cps and id-qt-unotice (RFC 5280 section 4.2.1.4).
const CPS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01];
const UNOTICE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02];

/// RFC 5280 section 6.1.1 (c), (e), (f) and (g).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PolicyInputs<'a> {
    /// user-initial-policy-set, as OID content octets: `None` (or a set
    /// holding anyPolicy) is any-policy.
    pub(crate) initial_policy_set: Option<&'a [&'a [u8]]>,
    /// initial-explicit-policy.
    pub(crate) explicit_policy: bool,
    /// initial-policy-mapping-inhibit.
    pub(crate) policy_mapping_inhibit: bool,
    /// initial-any-policy-inhibit.
    pub(crate) any_policy_inhibit: bool,
}

impl PolicyInputs<'static> {
    /// rssig's inputs (PATH-027): any policy, nothing required or inhibited.
    pub(crate) const RSSIG: Self = Self {
        initial_policy_set: None,
        explicit_policy: false,
        policy_mapping_inhibit: false,
        any_policy_inhibit: false,
    };
}

/// One certificate of a path as policy processing reads it: whether it is
/// self-issued, and the value (the extnValue's octets) of each policy
/// extension it carries.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PolicyCert<'a> {
    pub(crate) self_issued: bool,
    pub(crate) policies: Option<&'a [u8]>,
    pub(crate) mappings: Option<&'a [u8]>,
    pub(crate) constraints: Option<&'a [u8]>,
    pub(crate) inhibit_any_policy: Option<&'a [u8]>,
}

/// Which policy extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyExtension {
    CertificatePolicies,
    PolicyMappings,
    PolicyConstraints,
    InhibitAnyPolicy,
}

impl PolicyExtension {
    /// The extension's OID, dotted.
    pub(crate) fn oid(self) -> &'static str {
        match self {
            Self::CertificatePolicies => "2.5.29.32",
            Self::PolicyMappings => "2.5.29.33",
            Self::PolicyConstraints => "2.5.29.36",
            Self::InhibitAnyPolicy => "2.5.29.54",
        }
    }
}

/// Why policy processing fails a path. `index` counts the path from the
/// certificate the anchor issued (0) down to the signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyFailure {
    /// A policy extension does not decode (PATH-028).
    Malformed {
        index: usize,
        extension: PolicyExtension,
    },
    /// A policyMappings maps anyPolicy, or maps to it (RFC 5280 section
    /// 6.1.4 (a)).
    AnyPolicyMapped { index: usize },
    /// explicit_policy reached 0 with no valid policy left (RFC 5280 section
    /// 6.1.3 (f) and 6.1.5).
    NoValidPolicy,
    /// The tree outgrew [`MAX_POLICY_NODES`] or [`MAX_POLICY_VISITS`]
    /// (PATH-029).
    TreeTooLarge,
}

/// A log record's words for the failure (LIB-T026): its `details.reason`,
/// then the extension the error names, if any
/// (`malformed_extension: extension 2.5.29.32`). The record names the
/// certificate by its subject, where the error names it by
/// `details.certificate_sha256`.
impl core::fmt::Display for PolicyFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())?;
        match self {
            Self::Malformed { extension, .. } => write!(f, ": extension {}", extension.oid()),
            Self::AnyPolicyMapped { .. } => {
                write!(f, ": extension {}", PolicyExtension::PolicyMappings.oid())
            }
            Self::NoValidPolicy | Self::TreeTooLarge => Ok(()),
        }
    }
}

impl PolicyFailure {
    /// The `details.reason` the failure's error writes (PATH-030), by which a
    /// log record names it too (LIB-T026).
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::NoValidPolicy => "no_valid_policy",
            Self::AnyPolicyMapped { .. } => "any_policy_mapped",
            Self::TreeTooLarge => "policy_tree_limit",
            Self::Malformed { .. } => "malformed_extension",
        }
    }
}

/// A policy extension's value read: `Err(())` when it does not decode.
type Decoded<T> = Result<T, ()>;

/// The words of a message for an extension value that does not decode as
/// DER of its type (PATH-013).
pub(crate) const DOES_NOT_DECODE: &str = "does not decode";

/// How `value` fails as the policy extension `oid` (OID content octets),
/// read once: `None` for any other extension, `Some(None)` when it decodes,
/// and otherwise the words of the message that names it (PATH-028): the rule
/// of RFC 5280 a value that is DER of its type breaks (a certificatePolicies
/// that names a policy twice, section 4.2.1.4; a policyConstraints that is
/// empty, section 4.2.1.11), or [`DOES_NOT_DECODE`]. PATH-013's decoder of
/// the policy extensions, with the readers [`process_within`] reads them
/// with.
pub(crate) fn defect(oid: &[u8], value: &[u8]) -> Option<Option<&'static str>> {
    let not_decoding = |read: bool| (!read).then_some(DOES_NOT_DECODE);
    Some(match oid {
        CERTIFICATE_POLICIES => match read_policy_list(value) {
            Err(()) => Some(DOES_NOT_DECODE),
            Ok((_, true)) => Some("names a policy twice"),
            Ok((_, false)) => None,
        },
        // Without the map, which takes over 30 times the octets of a signer's
        // that the path builder is yet to refuse for its length (LIMIT-T061).
        POLICY_MAPPINGS => not_decoding(each_mapping(value, |_, _| {}).is_ok()),
        POLICY_CONSTRAINTS => match read_constraint_fields(value) {
            Err(()) => Some(DOES_NOT_DECODE),
            Ok((None, None)) => Some("is an empty SEQUENCE"),
            Ok(_) => None,
        },
        INHIBIT_ANY_POLICY => not_decoding(read_skip_certs_value(value).is_ok()),
        _ => return None,
    })
}

/// Whether `value` decodes as the policy extension `oid`; `None` for any
/// other extension ([`defect`]).
#[cfg(test)]
pub(crate) fn decodes(oid: &[u8], value: &[u8]) -> Option<bool> {
    defect(oid, value).map(|defect| defect.is_none())
}

/// One certificate's policy extensions, decoded.
struct Read<'a> {
    self_issued: bool,
    /// The policies asserted, anyPolicy apart.
    policies: Option<Policies<'a>>,
    /// issuerDomainPolicy to its subjectDomainPolicies, each set sorted.
    mappings: Option<BTreeMap<&'a [u8], Vec<&'a [u8]>>>,
    /// requireExplicitPolicy, inhibitPolicyMapping.
    constraints: (Option<u64>, Option<u64>),
    inhibit_any_policy: Option<u64>,
}

/// A certificatePolicies: its policies other than anyPolicy, as a set, and
/// whether it asserts anyPolicy. [`read_policy_list`] merges a policy
/// asserted twice and says so; [`read_policies`], which the tree reads
/// with, and [`defect`] fail it (RFC 5280 section 4.2.1.4 forbids the
/// repeat; PATH-028).
struct Policies<'a> {
    oids: BTreeSet<&'a [u8]>,
    any: bool,
}

impl<'a> Read<'a> {
    fn of(index: usize, cert: &PolicyCert<'a>) -> Result<Self, PolicyFailure> {
        fn read<'a, T>(
            index: usize,
            extension: PolicyExtension,
            value: Option<&'a [u8]>,
            read: fn(&'a [u8]) -> Decoded<T>,
        ) -> Result<Option<T>, PolicyFailure> {
            value
                .map(read)
                .transpose()
                .map_err(|()| PolicyFailure::Malformed { index, extension })
        }
        Ok(Self {
            self_issued: cert.self_issued,
            policies: read(
                index,
                PolicyExtension::CertificatePolicies,
                cert.policies,
                read_policies,
            )?,
            mappings: read(
                index,
                PolicyExtension::PolicyMappings,
                cert.mappings,
                read_mappings,
            )?,
            constraints: read(
                index,
                PolicyExtension::PolicyConstraints,
                cert.constraints,
                read_constraints,
            )?
            .unwrap_or_default(),
            inhibit_any_policy: read(
                index,
                PolicyExtension::InhibitAnyPolicy,
                cert.inhibit_any_policy,
                read_skip_certs_value,
            )?,
        })
    }
}

/// [`process_within`] for a search's first path.
#[cfg(test)]
pub(crate) fn process<'a>(
    path: &[PolicyCert<'a>],
    inputs: &PolicyInputs<'a>,
) -> Result<(), PolicyFailure> {
    process_counted(path, inputs).0
}

/// Process the policies of `path`, the certificate the anchor issued first
/// and the signer last, with `inputs`: RFC 5280 sections 6.1.2 (a) and (d)
/// to (f), 6.1.3 (d) to (f), 6.1.4 (a), (b) and (h) to (j), and 6.1.5 (a),
/// (b) and (g). Every certificate's policy extensions are decoded first,
/// from the top of the path down. Ok when the path has a valid policy where
/// one is required.
///
/// `spent` is what the search's earlier trees took of [`MAX_POLICY_VISITS`]
/// (PATH-029): this tree may take what is left, and the steps it took are
/// added, those of a tree that ran out included. Once `spent` reaches the
/// cap, whether a tree used exactly what was left or ran out and overshot
/// it, every later tree that takes a step fails.
///
/// `meter` is asked for each batch of steps before they are taken, after the
/// search's own cap has passed them, and returns whether the verification's
/// budget admits them (LIMIT-T015): a batch it refuses fails the path like
/// the cap does ([`PolicyFailure::TreeTooLarge`]), and the budget's counter
/// keeps the refusal for the verification to report.
pub(crate) fn process_within<'a>(
    path: &[PolicyCert<'a>],
    inputs: &PolicyInputs<'a>,
    spent: &mut usize,
    meter: &dyn Fn(usize) -> bool,
) -> Result<(), PolicyFailure> {
    let mut work = Work::within(MAX_POLICY_VISITS.saturating_sub(*spent));
    work.meter = Some(meter);
    let result = run(path, inputs, &mut work);
    *spent = spent.saturating_add(work.visits);
    result
}

/// [`process_within`] for a search's first path, with the nodes the tree
/// created and the steps it took, for the fuzz target that checks the caps
/// hold (`policy_tree`).
#[cfg(any(test, feature = "chain-harness"))]
pub(crate) fn process_counted<'a>(
    path: &[PolicyCert<'a>],
    inputs: &PolicyInputs<'a>,
) -> (Result<(), PolicyFailure>, usize, usize) {
    let mut work = Work::within(MAX_POLICY_VISITS);
    let result = run(path, inputs, &mut work);
    (result, work.nodes, work.visits)
}

fn run<'a>(
    path: &[PolicyCert<'a>],
    inputs: &PolicyInputs<'a>,
    work: &mut Work<'_>,
) -> Result<(), PolicyFailure> {
    let read = path
        .iter()
        .enumerate()
        .map(|(index, cert)| Read::of(index, cert))
        .collect::<Result<Vec<_>, _>>()?;
    let n = read.len() as u64;
    let initial = |inhibited: bool| if inhibited { 0 } else { n + 1 };
    // 6.1.2 (d) to (f).
    let mut explicit_policy = initial(inputs.explicit_policy);
    let mut inhibit_any_policy = initial(inputs.any_policy_inhibit);
    let mut policy_mapping = initial(inputs.policy_mapping_inhibit);
    // 6.1.2 (a).
    let mut tree = Some(Tree::new());
    // The root is a node of the tree, as in OpenSSL's count.
    work.node()?;
    for (index, cert) in read.iter().enumerate() {
        let last = index + 1 == read.len();
        // 6.1.3 (d) and (e).
        tree = match (tree, &cert.policies) {
            (Some(mut tree), Some(policies)) => {
                let any_allowed = inhibit_any_policy > 0 || (!last && cert.self_issued);
                tree.add_level(policies, any_allowed, work)?;
                tree.alive()
            }
            _ => None,
        };
        // 6.1.3 (f).
        if explicit_policy == 0 && tree.is_none() {
            return Err(PolicyFailure::NoValidPolicy);
        }
        if last {
            break;
        }
        // 6.1.4 (a) and (b).
        if let Some(mappings) = &cert.mappings {
            if mappings
                .iter()
                .any(|(issuer, subjects)| *issuer == ANY_POLICY || subjects.contains(&ANY_POLICY))
            {
                return Err(PolicyFailure::AnyPolicyMapped { index });
            }
            if let Some(mut mapped) = tree {
                mapped.map(mappings, policy_mapping > 0, work)?;
                tree = mapped.alive();
            }
        }
        // 6.1.4 (h) to (j).
        if !cert.self_issued {
            explicit_policy = explicit_policy.saturating_sub(1);
            policy_mapping = policy_mapping.saturating_sub(1);
            inhibit_any_policy = inhibit_any_policy.saturating_sub(1);
        }
        let (require, inhibit_mapping) = cert.constraints;
        if let Some(require) = require {
            explicit_policy = explicit_policy.min(require);
        }
        if let Some(inhibit) = inhibit_mapping {
            policy_mapping = policy_mapping.min(inhibit);
        }
        if let Some(inhibit) = cert.inhibit_any_policy {
            inhibit_any_policy = inhibit_any_policy.min(inhibit);
        }
    }
    // 6.1.5 (a) and (b): the signer.
    explicit_policy = explicit_policy.saturating_sub(1);
    if read
        .last()
        .is_some_and(|cert| cert.constraints.0 == Some(0))
    {
        explicit_policy = 0;
    }
    // 6.1.5 (g).
    let initial_set = inputs
        .initial_policy_set
        .filter(|set| !set.contains(&ANY_POLICY));
    if let Some(set) = initial_set {
        tree = match tree {
            Some(mut intersected) => {
                intersected.intersect(set, work)?;
                intersected.alive()
            }
            None => None,
        };
    }
    if explicit_policy > 0 || tree.is_some() {
        Ok(())
    } else {
        Err(PolicyFailure::NoValidPolicy)
    }
}

/// The work one tree has done, against its node cap and the steps left to
/// its search.
struct Work<'m> {
    nodes: usize,
    visits: usize,
    /// The steps this tree may take: what its search has left of
    /// [`MAX_POLICY_VISITS`].
    allowance: usize,
    /// Whether the verification's budget admits a batch of steps
    /// ([`process_within`]); none for a tree no budget is charged for.
    meter: Option<&'m dyn Fn(usize) -> bool>,
}

impl<'m> Work<'m> {
    fn within(allowance: usize) -> Self {
        Self {
            nodes: 0,
            visits: 0,
            allowance,
            meter: None,
        }
    }
    fn node(&mut self) -> Result<(), PolicyFailure> {
        if self.nodes == MAX_POLICY_NODES {
            return Err(PolicyFailure::TreeTooLarge);
        }
        self.nodes += 1;
        Ok(())
    }
    fn visit(&mut self, count: usize) -> Result<(), PolicyFailure> {
        self.visits = self.visits.saturating_add(count);
        if self.visits > self.allowance {
            return Err(PolicyFailure::TreeTooLarge);
        }
        if self.meter.is_some_and(|admits| !admits(count)) {
            return Err(PolicyFailure::TreeTooLarge);
        }
        Ok(())
    }
}

/// A node of the valid_policy_tree. Its qualifier_set is not kept.
#[derive(Clone, Debug)]
struct Node<'a> {
    valid_policy: &'a [u8],
    /// The expected_policy_set, sorted, without repeats.
    expected: Vec<&'a [u8]>,
    /// Its parent's index in the level above; 0 for the root.
    parent: usize,
    alive: bool,
}

impl<'a> Node<'a> {
    fn new(policy: &'a [u8], parent: usize) -> Self {
        Self {
            valid_policy: policy,
            expected: alloc::vec![policy],
            parent,
            alive: true,
        }
    }
}

/// The valid_policy_tree, by depth: the root alone at depth 0, then one
/// level for each certificate processed.
#[derive(Debug)]
struct Tree<'a> {
    levels: Vec<Vec<Node<'a>>>,
}

impl<'a> Tree<'a> {
    /// 6.1.2 (a): one anyPolicy node.
    fn new() -> Self {
        Self {
            levels: alloc::vec![alloc::vec![Node::new(ANY_POLICY, 0)]],
        }
    }

    /// The tree, or `None` (NULL) once no node is left.
    fn alive(self) -> Option<Self> {
        (!self.levels[0].is_empty()).then_some(self)
    }

    fn deepest(&self) -> &[Node<'a>] {
        self.levels.last().map_or(&[], Vec::as_slice)
    }

    /// 6.1.3 (d): the level of a certificate with `policies`.
    fn add_level(
        &mut self,
        policies: &Policies<'a>,
        any_allowed: bool,
        work: &mut Work<'_>,
    ) -> Result<(), PolicyFailure> {
        let above = self.deepest();
        let mut level = Vec::new();
        // The valid policies of each node's children so far.
        let mut children: BTreeMap<usize, BTreeSet<&'a [u8]>> = BTreeMap::new();
        let mut add =
            |work: &mut Work<'_>, level: &mut Vec<Node<'a>>, policy: &'a [u8], parent: usize| {
                work.node()?;
                level.push(Node::new(policy, parent));
                children.entry(parent).or_default().insert(policy);
                Ok::<(), PolicyFailure>(())
            };
        let any_node = above
            .iter()
            .position(|node| node.valid_policy == ANY_POLICY);
        // (1): each policy other than anyPolicy, under each node that expects
        // it, or else under the anyPolicy node.
        for policy in &policies.oids {
            let mut matched = false;
            for (parent, node) in above.iter().enumerate() {
                work.visit(1)?;
                if node.expected.binary_search(policy).is_ok() {
                    add(work, &mut level, policy, parent)?;
                    matched = true;
                }
            }
            if let (false, Some(parent)) = (matched, any_node) {
                add(work, &mut level, policy, parent)?;
            }
        }
        // (2): anyPolicy, where it may match, brings every expected policy no
        // child has yet.
        if policies.any && any_allowed {
            for (parent, node) in above.iter().enumerate() {
                for expected in &node.expected {
                    work.visit(1)?;
                    let taken = children
                        .get(&parent)
                        .is_some_and(|taken| taken.contains(expected));
                    if !taken {
                        work.node()?;
                        level.push(Node::new(expected, parent));
                    }
                }
            }
        }
        self.levels.push(level);
        // (3).
        self.prune(work)
    }

    /// 6.1.4 (b): `mappings` applied at the deepest level, or, when
    /// `allowed` is false, the mapped policies deleted there.
    fn map(
        &mut self,
        mappings: &BTreeMap<&'a [u8], Vec<&'a [u8]>>,
        allowed: bool,
        work: &mut Work<'_>,
    ) -> Result<(), PolicyFailure> {
        let depth = self.levels.len() - 1;
        for (issuer, subjects) in mappings {
            let level = &mut self.levels[depth];
            if !allowed {
                // (2).
                for node in level.iter_mut() {
                    work.visit(1)?;
                    if node.valid_policy == *issuer {
                        node.alive = false;
                    }
                }
                continue;
            }
            // (1).
            let mut found = false;
            for node in level.iter_mut() {
                work.visit(1)?;
                if node.valid_policy == *issuer {
                    work.visit(subjects.len())?;
                    node.expected.clone_from(subjects);
                    found = true;
                }
            }
            if found {
                continue;
            }
            let any_parent = level
                .iter()
                .find(|node| node.valid_policy == ANY_POLICY)
                .map(|node| node.parent);
            if let Some(parent) = any_parent {
                work.node()?;
                work.visit(subjects.len())?;
                level.push(Node {
                    valid_policy: issuer,
                    expected: subjects.clone(),
                    parent,
                    alive: true,
                });
            }
        }
        self.prune(work)
    }

    /// 6.1.5 (g) (iii), for a user-initial-policy-set `set` that is not
    /// any-policy.
    fn intersect(&mut self, set: &[&'a [u8]], work: &mut Work<'_>) -> Result<(), PolicyFailure> {
        // 1 and 2: each node whose parent is anyPolicy and whose own policy is
        // neither anyPolicy nor in the set goes, with its subtree (`prune`
        // takes the subtree).
        let mut valid_policy_node_set = BTreeSet::new();
        for depth in 1..self.levels.len() {
            let (above, below) = self.levels.split_at_mut(depth);
            let above = &above[depth - 1];
            for node in below[0].iter_mut() {
                work.visit(1)?;
                if above[node.parent].valid_policy != ANY_POLICY {
                    continue;
                }
                if node.valid_policy == ANY_POLICY {
                    continue;
                }
                valid_policy_node_set.insert(node.valid_policy);
                if !set.contains(&node.valid_policy) {
                    node.alive = false;
                }
            }
        }
        // 3: an anyPolicy node of depth n stands for each policy of the set
        // that no node of the valid_policy_node_set has, as a child of its
        // parent, and goes.
        let depth = self.levels.len() - 1;
        if let Some(any) = self.levels[depth]
            .iter()
            .position(|node| node.valid_policy == ANY_POLICY)
        {
            let parent = self.levels[depth][any].parent;
            self.levels[depth][any].alive = false;
            for policy in set {
                work.visit(1)?;
                if !valid_policy_node_set.contains(policy) {
                    work.node()?;
                    self.levels[depth].push(Node::new(policy, parent));
                }
            }
        }
        // 4.
        self.prune(work)
    }

    /// Delete every node whose parent is gone, then every node above the
    /// deepest level left without a child, until none is (RFC 5280 sections
    /// 6.1.3 (d)(3), 6.1.4 (b)(2) and 6.1.5 (g)(iii)(4)), and drop the
    /// deleted nodes.
    fn prune(&mut self, work: &mut Work<'_>) -> Result<(), PolicyFailure> {
        for depth in 1..self.levels.len() {
            let (above, below) = self.levels.split_at_mut(depth);
            let above = &above[depth - 1];
            for node in below[0].iter_mut() {
                work.visit(1)?;
                node.alive &= above[node.parent].alive;
            }
        }
        for depth in (0..self.levels.len() - 1).rev() {
            let (above, below) = self.levels.split_at_mut(depth + 1);
            let mut has_child = alloc::vec![false; above[depth].len()];
            for node in below[0].iter().filter(|node| node.alive) {
                has_child[node.parent] = true;
            }
            for (node, has_child) in above[depth].iter_mut().zip(has_child) {
                work.visit(1)?;
                node.alive &= has_child;
            }
        }
        // Drop the deleted nodes, renumbering each level's parents.
        let mut renumbered: Vec<usize> = Vec::new();
        for level in &mut self.levels {
            let mut kept = 0;
            let mut next = Vec::with_capacity(level.len());
            for node in level.iter() {
                next.push(kept);
                if node.alive {
                    kept += 1;
                }
            }
            level.retain(|node| node.alive);
            for node in level.iter_mut() {
                node.parent = renumbered.get(node.parent).copied().unwrap_or(0);
            }
            renumbered = next;
        }
        Ok(())
    }
}

/// A strict DER reader: definite lengths in their shortest form, of at most
/// four octets; a tag in the high-tag-number form is read too.
struct Der<'a> {
    input: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    fn at_end(&self) -> bool {
        self.input.is_empty()
    }

    fn take(&mut self, count: usize) -> Decoded<&'a [u8]> {
        if count > self.input.len() {
            return Err(());
        }
        let (taken, rest) = self.input.split_at(count);
        self.input = rest;
        Ok(taken)
    }

    /// The next element's tag and value.
    fn element(&mut self) -> Decoded<(u8, &'a [u8])> {
        let tag = self.take(1)?[0];
        if tag & 0x1f == 0x1f {
            // The high-tag-number form, which only an ANY qualifier may
            // hold: subsequent octets, the last without bit 8, the first
            // not 0x80, the number at least 31 (X.690 8.1.2.4). The tag is
            // returned as its first octet, which no tag expected here is.
            let mut number = 0u32;
            loop {
                let octet = self.take(1)?[0];
                if number == 0 && octet == 0x80 {
                    return Err(());
                }
                number = number.checked_mul(128).ok_or(())? | u32::from(octet & 0x7f);
                if octet & 0x80 == 0 {
                    break;
                }
            }
            // At most 31 bits, as OpenSSL (`asn1_get_object`) and Bouncy
            // Castle read a tag number.
            if !(31..=0x7fff_ffff).contains(&number) {
                return Err(());
            }
        }
        let first = self.take(1)?[0];
        let length = match first {
            0x00..=0x7f => usize::from(first),
            0x81..=0x84 => {
                let octets = self.take(usize::from(first & 0x7f))?;
                if octets[0] == 0 {
                    return Err(());
                }
                let length = octets
                    .iter()
                    .fold(0usize, |length, octet| (length << 8) | usize::from(*octet));
                if length < 0x80 {
                    return Err(());
                }
                length
            }
            _ => return Err(()),
        };
        Ok((tag, self.take(length)?))
    }

    /// The next element's value, which must have `tag`.
    fn expect(&mut self, tag: u8) -> Decoded<&'a [u8]> {
        match self.element()? {
            (actual, value) if actual == tag => Ok(value),
            _ => Err(()),
        }
    }

    /// The next element's value, if it has `tag`.
    fn optional(&mut self, tag: u8) -> Decoded<Option<&'a [u8]>> {
        if self.input.first() == Some(&tag) {
            self.expect(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    fn end(&self) -> Decoded<()> {
        if self.at_end() { Ok(()) } else { Err(()) }
    }
}

/// Read all of `input` as exactly one element with `tag`, its value read
/// entirely by `read`.
fn whole<'a, T>(
    input: &'a [u8],
    tag: u8,
    read: impl FnOnce(&mut Der<'a>) -> Decoded<T>,
) -> Decoded<T> {
    let mut outer = Der::new(input);
    let value = outer.expect(tag)?;
    outer.end()?;
    let mut inner = Der::new(value);
    let result = read(&mut inner)?;
    inner.end()?;
    Ok(result)
}

const SEQUENCE: u8 = 0x30;
const OID: u8 = 0x06;
const INTEGER: u8 = 0x02;
const IA5_STRING: u8 = 0x16;
const VISIBLE_STRING: u8 = 0x1a;
const BMP_STRING: u8 = 0x1e;
const UTF8_STRING: u8 = 0x0c;

/// An OBJECT IDENTIFIER's content octets: at least one subidentifier, each
/// in its shortest form.
fn read_oid<'a>(der: &mut Der<'a>) -> Decoded<&'a [u8]> {
    let value = der.expect(OID)?;
    oid_value(value)?;
    Ok(value)
}

/// An OBJECT IDENTIFIER's content octets, checked.
fn oid_value(value: &[u8]) -> Decoded<()> {
    let mut starts = true;
    for octet in value {
        if starts && *octet == 0x80 {
            return Err(());
        }
        starts = octet & 0x80 == 0;
    }
    if value.is_empty() || !starts {
        return Err(());
    }
    Ok(())
}

/// An INTEGER in its shortest two's-complement form.
fn read_integer<'a>(der: &mut Der<'a>, tag: u8) -> Decoded<&'a [u8]> {
    let value = der.expect(tag)?;
    integer_value(value)?;
    Ok(value)
}

/// An INTEGER's content octets, checked.
fn integer_value(value: &[u8]) -> Decoded<()> {
    match value {
        [] => Err(()),
        [0x00, next, ..] | [0xff, next, ..] if (next & 0x80 == 0) == (value[0] == 0) => Err(()),
        _ => Ok(()),
    }
}

/// SkipCerts ::= INTEGER (0..MAX), as a count: a negative value does not
/// decode; one beyond `u64` saturates, as any count beyond the path's length
/// acts alike.
fn read_skip_certs(der: &mut Der<'_>, tag: u8) -> Decoded<u64> {
    let value = read_integer(der, tag)?;
    if value[0] & 0x80 != 0 {
        return Err(());
    }
    Ok(value.iter().fold(0u64, |count, octet| {
        count
            .checked_mul(256)
            .map_or(u64::MAX, |count| count | u64::from(*octet))
    }))
}

/// inhibitAnyPolicy: InhibitAnyPolicy ::= SkipCerts.
fn read_skip_certs_value(value: &[u8]) -> Decoded<u64> {
    let mut der = Der::new(value);
    let count = read_skip_certs(&mut der, INTEGER)?;
    der.end()?;
    Ok(count)
}

/// certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation.
/// A policy named twice fails the read, as one that does not decode.
fn read_policies(value: &[u8]) -> Decoded<Policies<'_>> {
    match read_policy_list(value)? {
        (policies, false) => Ok(policies),
        (_, true) => Err(()),
    }
}

/// [`read_policies`], reading a policy named twice as one, and saying
/// whether one was ([`defect`]).
fn read_policy_list(value: &[u8]) -> Decoded<(Policies<'_>, bool)> {
    whole(value, SEQUENCE, |list| {
        let mut repeated = false;
        let mut policies = Policies {
            oids: BTreeSet::new(),
            any: false,
        };
        if list.at_end() {
            return Err(());
        }
        while !list.at_end() {
            let information = list.expect(SEQUENCE)?;
            let mut information = Der::new(information);
            let policy = read_oid(&mut information)?;
            if let Some(qualifiers) = information.optional(SEQUENCE)? {
                read_qualifiers(qualifiers)?;
            }
            information.end()?;
            // A policy, anyPolicy included, named twice: "A certificate
            // policy OID MUST NOT appear more than once" (RFC 5280 section
            // 4.2.1.4). An OID is compared by its octets, which a DER OID
            // writes one way only (`read_oid`).
            let first = if policy == ANY_POLICY {
                !core::mem::replace(&mut policies.any, true)
            } else {
                policies.oids.insert(policy)
            };
            repeated |= !first;
        }
        Ok((policies, repeated))
    })
}

/// policyQualifiers: SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo, each
/// SEQUENCE { policyQualifierId, qualifier ANY DEFINED BY it }: a CPS
/// pointer is an IA5String, a user notice a UserNotice, and any other
/// qualifier one element (OpenSSL 3a3f1356 `crypto/x509/v3_cpols.c`,
/// `POLICYQUALINFO_adb`).
fn read_qualifiers(qualifiers: &[u8]) -> Decoded<()> {
    let mut list = Der::new(qualifiers);
    // An empty list is read, as OpenSSL reads a SEQUENCE OF, though RFC
    // 5280 sizes it 1..MAX.
    while !list.at_end() {
        let info = list.expect(SEQUENCE)?;
        let mut info = Der::new(info);
        let id = read_oid(&mut info)?;
        match id {
            CPS => read_text(&mut info, &[IA5_STRING])?,
            UNOTICE => {
                let notice = info.expect(SEQUENCE)?;
                read_user_notice(notice)?;
            }
            _ => {
                let (tag, value) = info.element()?;
                read_any(tag, value)?;
            }
        }
        info.end()?;
    }
    Ok(())
}

/// UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL,
/// explicitText DisplayText OPTIONAL }, NoticeReference ::= SEQUENCE {
/// organization DisplayText, noticeNumbers SEQUENCE OF INTEGER }.
fn read_user_notice(notice: &[u8]) -> Decoded<()> {
    let mut notice = Der::new(notice);
    if let Some(reference) = notice.optional(SEQUENCE)? {
        let mut reference = Der::new(reference);
        read_text(&mut reference, DISPLAY_TEXT)?;
        let numbers = reference.expect(SEQUENCE)?;
        reference.end()?;
        let mut numbers = Der::new(numbers);
        while !numbers.at_end() {
            read_integer(&mut numbers, INTEGER)?;
        }
    }
    if !notice.at_end() {
        read_text(&mut notice, DISPLAY_TEXT)?;
    }
    notice.end()
}

/// An ANY qualifier, read as OpenSSL 3a3f1356 reads one (`asn1_ex_c2i`,
/// `crypto/asn1/tasn_dec.c:858-975`), and as DER, which allows no
/// constructed string: of the universal class, a BOOLEAN is one octet, a
/// NULL empty, an INTEGER or ENUMERATED in its shortest form, an OBJECT
/// IDENTIFIER valid, a BIT STRING at least its unused-bits octet, at most 7
/// (`ossl_c2i_ASN1_BIT_STRING`), a UniversalString in whole four-octet and a
/// BMPString in whole two-octet characters, a UTCTime at least 13 and a
/// GeneralizedTime at least 15 octets; a SEQUENCE, SET, EXTERNAL, EMBEDDED
/// PDV or CHARACTER STRING is constructed, the last three of well-formed
/// elements, every other universal type primitive, and no element an
/// end-of-contents marker. An element of another class reads
/// as it is.
fn read_any(tag: u8, value: &[u8]) -> Decoded<()> {
    const BOOLEAN: u8 = 0x01;
    const BIT_STRING: u8 = 0x03;
    const NULL: u8 = 0x05;
    const ENUMERATED: u8 = 0x0a;
    const UTC_TIME: u8 = 0x17;
    const GENERALIZED_TIME: u8 = 0x18;
    const UNIVERSAL_STRING: u8 = 0x1c;
    let universal = tag & 0xc0 == 0;
    let constructed = tag & 0x20 != 0;
    let valid = match (universal, constructed, tag & 0x1f) {
        (false, ..) => true,
        // SEQUENCE and SET, kept encoded; EXTERNAL, EMBEDDED PDV and
        // CHARACTER STRING, which X.690 encodes as sequences and OpenSSL
        // collects (`asn1_collect`), only of well-formed elements.
        (true, true, 0x10 | 0x11) => true,
        (true, true, 0x08 | 0x0b | 0x1d) => collects(value, COLLECT_DEPTH).is_ok(),
        (true, true, _) => false,
        (true, false, number) => match number {
            BOOLEAN => value.len() == 1,
            NULL => value.is_empty(),
            INTEGER | ENUMERATED => integer_value(value).is_ok(),
            OID => oid_value(value).is_ok(),
            BIT_STRING => value.first().is_some_and(|unused| *unused <= 7),
            UNIVERSAL_STRING => value.len().is_multiple_of(4),
            BMP_STRING => value.len().is_multiple_of(2),
            UTC_TIME => value.len() >= 13,
            GENERALIZED_TIME => value.len() >= 15,
            // The end-of-contents marker, which a definite length never
            // holds (OpenSSL: ASN1_R_UNEXPECTED_EOC).
            0x00 | 0x08 | 0x0b | 0x10 | 0x11 | 0x1d => false,
            _ => true,
        },
    };
    if valid { Ok(()) } else { Err(()) }
}

/// How deep OpenSSL collects constructed elements (`ASN1_MAX_STRING_NEST`).
const COLLECT_DEPTH: usize = 5;

/// Whether `value` is a run of well-formed elements, a constructed one's own
/// read the same way at most `depth` levels down, none an end-of-contents
/// marker: what OpenSSL's `asn1_collect` reads.
fn collects(value: &[u8], depth: usize) -> Decoded<()> {
    let mut elements = Der::new(value);
    while !elements.at_end() {
        let (tag, inner) = elements.element()?;
        if tag == 0x00 {
            return Err(());
        }
        if tag & 0x20 != 0 {
            collects(inner, depth.checked_sub(1).ok_or(())?)?;
        }
    }
    Ok(())
}

/// DisplayText's choices.
const DISPLAY_TEXT: &[u8] = &[IA5_STRING, VISIBLE_STRING, BMP_STRING, UTF8_STRING];

/// One string of a type in `types`, read as OpenSSL 3a3f1356 reads it
/// (`asn1_ex_c2i`): its tag, and a BMPString in whole two-octet characters;
/// its characters are not checked against the type, so a qualifier a CA
/// wrote with an octet its string type does not allow still reads. Its
/// length is not checked against DisplayText's 200.
fn read_text(der: &mut Der<'_>, types: &[u8]) -> Decoded<()> {
    let (tag, value) = der.element()?;
    if types.contains(&tag) && (tag != BMP_STRING || value.len().is_multiple_of(2)) {
        Ok(())
    } else {
        Err(())
    }
}

/// policyMappings ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE {
/// issuerDomainPolicy, subjectDomainPolicy }: gives each mapping's two to
/// `visit`, those before one that does not decode too.
fn each_mapping<'a>(value: &'a [u8], mut visit: impl FnMut(&'a [u8], &'a [u8])) -> Decoded<()> {
    whole(value, SEQUENCE, |list| {
        if list.at_end() {
            return Err(());
        }
        while !list.at_end() {
            let mapping = list.expect(SEQUENCE)?;
            let mut mapping = Der::new(mapping);
            let issuer = read_oid(&mut mapping)?;
            let subject = read_oid(&mut mapping)?;
            mapping.end()?;
            #[cfg(test)]
            super::counts::mapping(false);
            visit(issuer, subject);
        }
        Ok(())
    })
}

/// A policyMappings as each issuerDomainPolicy's subjectDomainPolicies.
fn read_mappings(value: &[u8]) -> Decoded<BTreeMap<&[u8], Vec<&[u8]>>> {
    let mut mappings: BTreeMap<&[u8], BTreeSet<&[u8]>> = BTreeMap::new();
    each_mapping(value, |issuer, subject| {
        #[cfg(test)]
        super::counts::mapping(true);
        mappings.entry(issuer).or_default().insert(subject);
    })?;
    Ok(mappings
        .into_iter()
        .map(|(issuer, subjects)| (issuer, subjects.into_iter().collect()))
        .collect())
}

/// Fuzzing and tests only, an oracle for the two readers of a policyMappings:
/// whether `value` decodes as one, by a loop of its own that keeps every
/// mapping, as rssig read one before LIMIT-T061. Panics unless
/// [`read_mappings`] gives the same map.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn mappings_decode(value: &[u8]) -> bool {
    let read = whole(value, SEQUENCE, |list| {
        if list.at_end() {
            return Err(());
        }
        let mut mappings: BTreeMap<&[u8], BTreeSet<&[u8]>> = BTreeMap::new();
        while !list.at_end() {
            let mapping = list.expect(SEQUENCE)?;
            let mut mapping = Der::new(mapping);
            let issuer = read_oid(&mut mapping)?;
            let subject = read_oid(&mut mapping)?;
            mapping.end()?;
            mappings.entry(issuer).or_default().insert(subject);
        }
        Ok(mappings
            .into_iter()
            .map(|(issuer, subjects)| (issuer, subjects.into_iter().collect()))
            .collect())
    });
    assert_eq!(read_mappings(value), read, "{value:02x?}");
    read.is_ok()
}

/// policyConstraints ::= SEQUENCE { requireExplicitPolicy \[0\] SkipCerts
/// OPTIONAL, inhibitPolicyMapping \[1\] SkipCerts OPTIONAL }, each IMPLICIT,
/// with at least one of them.
fn read_constraints(value: &[u8]) -> Decoded<(Option<u64>, Option<u64>)> {
    match read_constraint_fields(value)? {
        // RFC 5280 section 4.2.1.11: "Conforming CAs MUST NOT issue
        // certificates where policy constraints is an empty sequence";
        // OpenSSL 3a3f1356 marks such a certificate's policies invalid
        // (`pcy_cache.c:115-117`).
        (None, None) => Err(()),
        fields => Ok(fields),
    }
}

/// [`read_constraints`], reading an empty SEQUENCE as no constraint
/// ([`defect`]).
fn read_constraint_fields(value: &[u8]) -> Decoded<(Option<u64>, Option<u64>)> {
    whole(value, SEQUENCE, |fields| {
        let mut read = |tag| {
            if fields.input.first() == Some(&tag) {
                read_skip_certs(fields, tag).map(Some)
            } else {
                Ok(None)
            }
        };
        Ok((read(0x80)?, read(0x81)?))
    })
}

#[cfg(test)]
mod tests;
