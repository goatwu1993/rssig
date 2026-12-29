//! The slowest files known once only the 64 `reports` are left (LIMIT-T080),
//! which LIMIT-T027 is to leave: the rows of [`slowest_files_figures`], whose
//! bounds are in `docs/verification-budgets.md`, "The slowest files", and the
//! same files in small, which an ordinary test verifies.
use super::super::crl_signer_figures::{
    Beside, Keys, NAMED, ca, crl_that_lists, own_keys_of, signed, unused as beside,
};
use super::*;
use crate::verify::budget::Budget;

/// What `budget` was charged of what a [`Spent`] counts.
pub(super) fn spent(budget: &Budget<'_>) -> Spent {
    [
        budget.reports.used(),
        budget.path_searches.used(),
        budget.crypto.used(),
        budget.name_constraint_comparisons.used(),
        budget.path_work.used(),
    ]
}

/// The keys, of P-384 but for the signers'.
const ROOT: u8 = 2;
/// `Q1` to `Q4`'s is this and their number.
const TOPS: u8 = 2;
const X: u8 = 10;
const P: u8 = 11;
const N: u8 = 12;
const DEAD: u8 = 13;
const CRL_SIGNERS: core::ops::Range<u8> = 20..28;

/// The three usages of an RDP signer, in the order rssig tries them.
const USAGES: [&[u8]; 3] = [
    &[43, 6, 1, 5, 5, 7, 3, 3],
    &[43, 6, 1, 5, 5, 7, 3, 1],
    &[43, 6, 1, 4, 1, 130, 55, 54, 1, 2],
];

/// The names a certificate has and those another excludes.
#[derive(Clone, Copy)]
enum Names {
    Dns,
    Email,
}

impl Names {
    /// `count` names of 251 octets, two short of the most rssig reads. Each octet is a
    /// letter of either case, a digit, `_`, `-` or `.`, each kind as often, at random by
    /// `seed`: no two names are alike, and a processor cannot foresee the branches of the
    /// check that reads both names of a comparison whole. The slowest found: labels of 63
    /// `x` take 1.4 µs a subtree.
    fn of(self, count: usize, seed: u64) -> Vec<Vec<u8>> {
        let mut below = xml_shapes::numbers(seed);
        let mut one = |_| {
            let mut host = String::new();
            for at in 0..251 {
                let label = host.len() - host.rfind('.').map_or(0, |dot| dot + 1);
                // A label holds 1 to 63 octets, `-` not at an end, and the last no digits alone.
                let inside = label > 0 && at < 250;
                let kind = if label > 58 && inside { 5 } else { below(6) };
                host.push(match kind {
                    0 => char::from(b'A' + below(26) as u8),
                    1 if at < 250 => char::from(b'0' + below(10) as u8),
                    2 => '_',
                    3 if inside => '-',
                    5 if inside && !host.ends_with('-') => '.',
                    _ => char::from(b'a' + below(26) as u8),
                });
            }
            match self {
                Self::Dns => forge::dns(&host),
                Self::Email => forge::email(&format!("a@{host}")),
            }
        };
        (0..count).map(&mut one).collect()
    }
}

/// How much one path search spends, those of its CRL signers included.
#[derive(Clone, Copy)]
struct Size {
    names: Names,
    /// How many names are compared with how many subtrees of each of four CAs.
    compared: (usize, usize),
    /// How many paths end at a signature that does not verify: middle
    /// certificates times top ones, those filled to 64 KB if `filled`.
    dead: (u8, u8),
    filled: bool,
    /// The certificates on each of three levels that lead to no root: their
    /// cube is most of the path-build calls.
    tree: u16,
    /// The CRLs the eight CRL signers sign of one issuer.
    crls: u16,
    /// Whether every signer is of the same issuers, so that the store holds the
    /// CRLs of one.
    shared: bool,
}

/// A search and each of its eight signers' spend 100 signature checks of
/// certificates, close to 250,000 subtrees and 200,000 path-build calls, and
/// together 1,023 checks of CRLs.
const WHOLE: Size = Size {
    names: Names::Dns,
    compared: (250, 245),
    dead: (31, 3),
    filled: true,
    tree: 58,
    crls: 508,
    shared: false,
};
/// [`WHOLE`] with the CRLs of one issuer, which with the seven others are the most the
/// command line loads.
const SIXTY_FOUR_CRLS: Size = Size {
    crls: 57,
    shared: true,
    ..WHOLE
};
const SMALL: Size = Size {
    names: Names::Dns,
    compared: (3, 2),
    dead: (1, 2),
    filled: false,
    tree: 2,
    crls: 8,
    shared: false,
};

impl Size {
    /// Whether the path that verifies takes the last of a search's 100
    /// signature checks.
    fn spends_its_checks(self) -> bool {
        usize::from(self.dead.0) * usize::from(self.dead.1) + 7 == 100
    }
}

fn numbered(mut cert: Cert, n: u16) -> Cert {
    cert.serial = tlv(2, &serial(n));
    cert
}

/// The content octets of a serial number told by `n`.
fn serial(n: u16) -> Vec<u8> {
    [&[1][..], &n.to_be_bytes()].concat()
}

/// The seeds of the names of a signer and of `N`; `Q1` to `Q4`'s are 1 to 4.
const OF_SIGNER: u64 = 5;
const OF_N: u64 = 6;

/// `Q1` to `Q4`, below the root, each of which excludes names of its own.
fn constrained(size: Size) -> Vec<Vec<u8>> {
    let one = |n: u8| {
        let excluded = size.names.of(size.compared.1, n.into());
        let (above, key) = match n {
            4 => ("R".into(), ROOT),
            _ => (format!("Q{}", n + 1), TOPS + n + 1),
        };
        let cert = ca(n, &format!("Q{n}"), TOPS + n, &above, key);
        signed(&cert.with(forge::name_constraints(None, Some(&excluded))))
    };
    (1..=4).map(one).collect()
}

/// The certificates above `X`'s issuers `P` and their CRL signers, as the file
/// holds them, so each search tries what fails before the path that verifies.
fn above(size: Size) -> Vec<Vec<u8>> {
    // Of `Q1`'s name: one that leads to the tree and one to the dead ends.
    let mut all = vec![
        ca(1, "Q1", TOPS + 1, "D1", DEAD).der(),
        ca(2, "Q1", TOPS + 1, "B", DEAD).der(),
    ];
    for (subject, issuer) in [("D1", "D2"), ("D2", "D3"), ("D3", "nobody")] {
        let cert = ca(1, subject, DEAD, issuer, DEAD);
        all.extend((0..size.tree).map(|n| numbered(cert.clone(), n).der()));
    }
    all.extend((0..size.dead.0).map(|n| ca(n, "B", DEAD, "C", DEAD).der()));
    // The root's key checks the signature of each of these, over all of it.
    all.extend((0..size.dead.1).map(|n| {
        let mut cert = ca(n, "C", DEAD, "R", ROOT);
        if size.filled {
            cert = cert.with(forge::extension(&[42, 3, 4], false, &vec![0; ROOM - 200]));
        }
        cert.der()
    }));
    // `N`'s names are compared in a CRL signer's search, as a signer's own are in its.
    all.push(ca(1, "N", N, "R", ROOT).der());
    let names = forge::san(&size.names.of(size.compared.0, OF_N));
    all.push(signed(
        &numbered(ca(1, "N", N, "Q1", TOPS + 1), u16::MAX).with(names),
    ));
    all.extend(constrained(size));
    all
}

/// The CRLs of the certificates [`above`] lists that verify, and of `P`'s, whose
/// `revoked` are.
fn crls_above(revoked: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut all = vec![
        crl_that_lists("R", ROOT, 0, &[]),
        crl_that_lists("N", N, 0, &[]),
        crl_that_lists("Q1", TOPS + 1, 0, revoked),
    ];
    all.extend((2..=4).map(|n| crl_that_lists(&format!("Q{n}"), TOPS + n, 0, &[])));
    all
}

/// One signer: its certificate, those below [`above`], and their CRLs. Its
/// issuer `X <n>` has a certificate for each of `usages`, or one for any, issued by
/// a `P` of its own, whose CRLs eight other certified keys sign. Where the issuers are
/// `shared`, the first signer alone gives their CRLs.
fn signer(n: u16, usages: &[&[u8]], size: Size) -> (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let of = if size.shared { 0 } else { n };
    let x = format!("X {of}");
    let mut leaf = numbered(Cert::leaf("signer", 1, &x, X), n);
    if !usages.is_empty() {
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(usages);
    }
    // Signed by a P-384 key.
    let algorithm = ca(1, "X", X, "X", X).inner_algorithm;
    (leaf.inner_algorithm, leaf.outer_algorithm) = (algorithm.clone(), algorithm);
    let leaf = signed(&leaf.with(forge::san(&size.names.of(size.compared.0, OF_SIGNER))));
    let mut held = Vec::new();
    let mut crls = vec![crl_that_lists(&x, X, 0, &[])];
    for at in 0..usages.len().max(1) {
        let p = format!("P {of} {at}");
        let mut issuer = numbered(ca(1, &x, X, &p, P), at as u16);
        if let Some(usage) = usages.get(at) {
            issuer = issuer.with(forge::eku(&[*usage]));
        }
        held.push(signed(&issuer));
        // Before the CRL signers, which are of its name.
        let serial = 3 * of + at as u16;
        held.push(signed(&numbered(ca(1, &p, P, "Q1", TOPS + 1), serial)));
        held.extend(CRL_SIGNERS.map(|key| signed(&ca(key, &p, key, "N", N))));
        let signs = |mark: u16| CRL_SIGNERS.start + (mark % 8) as u8;
        crls.extend((0..size.crls).map(|mark| crl_that_lists(&p, signs(mark), mark, &[])));
    }
    if of != n {
        crls.clear();
    }
    (leaf, held, crls)
}

/// What a path search spends with its eight CRL signers': signature checks,
/// subtrees and path-build calls. One that rejects the path that verifies
/// (`fails`) goes on through each CRL signer, whose name `X`'s issuer has, until the
/// 100 checks are spent, as [`WHOLE`]'s then are.
fn one_search(size: Size, fails: bool) -> [usize; 3] {
    let dead = usize::from(size.dead.0) * usize::from(size.dead.1);
    let (names, subtrees) = size.compared;
    let tree = usize::from(size.tree);
    // From `Q1` up: three of its name, those that lead nowhere, and `Q2` to `Q4`.
    let calls = 3 + tree + tree * tree + tree * tree * tree + usize::from(size.dead.0) + dead + 3;
    let checks = (dead + 7) + 8 * (dead + 1 + 6) + 2 * usize::from(size.crls) + 7;
    // Each certificate's subject is compared too.
    let compared = |below: usize| (4 * names + (below..below + 4).sum::<usize>()) * subtrees;
    let (more_checks, more_calls) = match fails {
        false => (0, 0),
        // The CRL signer's and the first `N`'s call; no check is left for its path.
        true if size.spends_its_checks() => (0, 2),
        // Through the second `N` a path is one certificate too long.
        true => (8 * (1 + dead), 8 * (3 + calls)),
    };
    [
        checks + more_checks,
        compared(3) + 8 * compared(2),
        9 * (calls + 2) + more_calls,
    ]
}

/// Row a: a PE of `signatures` signatures, all but the first nested in it.
fn signatures(signatures: u16, size: Size) -> Input {
    let above = above(size);
    let mut crls = crls_above(&[]);
    let mut file = Vec::new();
    for n in (0..signatures).rev() {
        let (der, held, own) = signer(n, &[], size);
        crls.extend(own);
        let certificates = [&[der.clone()][..], &held, &above].concat();
        // Those made so far are nested in the last.
        let nested = if n == 0 {
            core::mem::take(&mut file)
        } else {
            vec![]
        };
        file.push(authenticode(&Signs { der, key: 1 }, &certificates, &nested));
    }
    let count = usize::from(signatures);
    let [checks, subtrees, calls] = one_search(size, false);
    Input {
        file: pe_of(&file[0]),
        crls,
        roots: vec![signed(&ca(1, "R", ROOT, "R", ROOT))],
        spends: Some([
            count,
            9 * count,
            count * (1 + checks),
            count * subtrees,
            count * calls,
        ]),
        ..Input::default()
    }
}

/// Row b: an RDP file of `signers` signers, whose path under each of the first
/// two usages is revoked and under the last verifies.
fn rdp(signers: u16, size: Size) -> Input {
    let revoked: Vec<_> = (0..signers)
        .flat_map(|n| [3 * n, 3 * n + 1])
        .map(serial)
        .collect();
    let mut crls = crls_above(&revoked);
    let (mut certificates, mut infos) = (Vec::new(), Vec::new());
    for n in 0..signers {
        let (der, held, own) = signer(n, &USAGES, size);
        infos.extend(rdp_info(&der));
        certificates.push(der);
        if n == 0 || !size.shared {
            certificates.extend(held);
        }
        crls.extend(own);
    }
    certificates.extend(above(size));
    let count = usize::from(signers);
    let [checks, subtrees, calls] = one_search(size, false);
    let [failing_checks, _, failing_calls] = one_search(size, true);
    // The certificates of `X` for the other usages are tried and refused: those
    // before it in the file, and those after it where checks are left.
    let refused = if size.spends_its_checks() {
        1 + 2
    } else {
        3 * 2
    };
    let calls = 2 * failing_calls + calls + refused;
    Input {
        file: rdp_of(&certificates, infos),
        crls,
        roots: vec![signed(&ca(1, "R", ROOT, "R", ROOT))],
        spends: Some([
            count,
            27 * count,
            count * (1 + 2 * failing_checks + checks),
            count * 3 * subtrees,
            count * calls,
        ]),
        ..Input::default()
    }
}

/// Row c: a PE of one signature whose one search compares as many subtrees, of
/// `names`, and does little else.
fn subtrees(names: Names, compared: (usize, usize)) -> Input {
    let size = Size {
        names,
        compared,
        ..SMALL
    };
    let mut leaf = Cert::leaf("signer", 1, "Q1", TOPS + 1);
    let algorithm = ca(1, "X", X, "X", X).inner_algorithm;
    (leaf.inner_algorithm, leaf.outer_algorithm) = (algorithm.clone(), algorithm);
    let der = signed(&leaf.with(forge::san(&names.of(compared.0, OF_SIGNER))));
    let certificates = [vec![der.clone()], constrained(size)].concat();
    // The leaf and the certificates between it and each of the four.
    let below = 4 * compared.0 + 1 + 2 + 3 + 4;
    Input {
        file: pe_of(&authenticode(&Signs { der, key: 1 }, &certificates, &[])),
        roots: vec![signed(&ca(1, "R", ROOT, "R", ROOT))],
        spends: Some([1, 1, 1 + 5, below * compared.1, 4]),
        ..Input::default()
    }
}

/// Row d: `signers` RDP signers of 50 paths each, beside 15,000 certificates of their own
/// key that 60 CRLs name.
fn named(signers: u16, last_usage: bool) -> Input {
    let (file, crls) = own_keys_of(50, signers, 60, Keys::Own, last_usage);
    let count = usize::from(signers);
    // The CRLs of the issuer and the root's, each under one key.
    let pairs = 60 + 2;
    let failing = 49 * 2 + pairs;
    // One that fails tries each certificate the CRLs name too.
    let (searches, checks, calls) = match last_usage {
        true => (
            3,
            1 + 2 * failing + 50 * 2 + pairs,
            3 * 50 + 2 * usize::from(NAMED),
        ),
        false => (1, 1 + 50 * 2 + pairs, 50),
    };
    Input {
        file,
        crls,
        spends: Some([count, searches * count, checks * count, 0, calls * count]),
        ..Input::default()
    }
}

/// Row e: `signers` RDP signers of three searches each, beside certificates full
/// of extensions of 9 octets, `octets` in all, which each search reads.
fn long_beside(signers: u16, octets: usize) -> Input {
    let (mut certificates, mut infos) = (Vec::new(), Vec::new());
    for n in 0..signers {
        let mut leaf = numbered(Cert::leaf("signer", 1, "X", X), n);
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(&USAGES);
        let der = leaf.der();
        infos.extend(rdp_info(&der));
        certificates.push(der);
    }
    certificates.push(
        Cert::ca("X", X, "R", 3)
            .with(forge::eku(&USAGES[2..]))
            .der(),
    );
    let (mut n, mut held) = (0, 0);
    while held < octets {
        let der = beside(n, Beside::Long);
        held += der.len();
        n += 1;
        certificates.push(der);
    }
    let count = usize::from(signers);
    Input {
        file: rdp_of(&certificates, infos),
        crls: vec![
            full_crl(&forge::name("X"), X),
            full_crl(&forge::name("R"), 3),
        ],
        // The first two usages end at `X`, the last checks two certificates and two CRLs.
        spends: Some([count, 3 * count, count * (1 + 2 + 2), 0, 3 * count]),
        ..Input::default()
    }
}

/// Answers each request with the next CRL of the issuer it is about, and no URL.
#[cfg(feature = "retrieval")]
pub(super) struct OneARound {
    answers: Vec<Vec<u8>>,
}

#[cfg(feature = "retrieval")]
impl OneARound {
    pub(super) fn new(answers: Vec<Vec<u8>>) -> Self {
        Self { answers }
    }

    pub(super) fn has_answers(&self) -> bool {
        !self.answers.is_empty()
    }
}

#[cfg(feature = "retrieval")]
impl crate::retrieval::CrlSource for OneARound {
    fn crls(
        &mut self,
        request: &crate::retrieval::CrlRequest<'_>,
    ) -> Result<crate::retrieval::CrlResponse, crate::retrieval::CrlSourceError> {
        let of_issuer = |der: &Vec<u8>| {
            let crl: x509_cert::crl::CertificateList = ::der::Decode::from_der(der).unwrap();
            crl.tbs_cert_list.issuer.to_der().unwrap() == request.issuer
        };
        let answer = crate::retrieval::CrlResponse::new();
        Ok(match self.answers.iter().position(of_issuer) {
            Some(next) => {
                answer.with_crl(crate::retrieval::SourcedCrl::new(self.answers.remove(next)))
            }
            None => answer,
        })
    }
}

/// Row f: a bundle of `members` packages whose XML and the packages declare close to 256 MiB together if
/// `filled`, and the CRLs a source answers with, one a round: each of the last
/// `waits` packages has a path of its own, which none in the store clears. So
/// the file is verified once until the first of those, once without revocation,
/// and once a round. Each pass spends a report for each signature, so 64 allow four
/// of 16; [`read_again`] has the most passes.
#[cfg(feature = "retrieval")]
fn asked(members: usize, waits: usize, filled: bool) -> Input {
    use appx_fixtures::{BM, CT, Part, block_map, filled_xml, part, parts};
    const ISSUER: u8 = 2;
    // The publisher the manifest names, issued by `I`.
    let mut leaf = Cert::leaf("signer", 1, "I", ISSUER);
    leaf.subject = identity().cert.tbs_certificate.subject.to_der().unwrap();
    let der = leaf.der();
    let id = identity_of(&Signs {
        der: der.clone(),
        key: 1,
    });
    // The certificate of `I` that the root issued, or `M <n>`, which it issued.
    let common = Cert::ca("I", ISSUER, "R", 3).der();
    let own = |n: usize| {
        let name = format!("M {n}");
        let mut issuer = Cert::ca("I", ISSUER, &name, 4);
        issuer.serial = tlv(2, &[5]);
        let mut above = Cert::ca(&name, 4, "R", 3);
        above.serial = tlv(2, &[6, n as u8]);
        vec![issuer.der(), above.der()]
    };
    let mut unsigned = parts("", crypto::Hash::Sha256);
    if filled {
        let mut fill = |name: &str, root: &str, (declared, elements): (String, String)| {
            let one = unsigned.iter_mut().find(|part| part.name == name).unwrap();
            let text = filled_xml(&one.data, root, &declared, &elements);
            *one = part(name, text.as_bytes(), true);
        };
        // The slowest manifest found, and content types that verify.
        let (again, spaces) = (Xml::TenthAgain, Xml::Namespaces);
        let count = most(Reader::Manifest, again);
        fill(MANIFEST, "Package", again.filling(count, &|_| "x".into()));
        let count = most(Reader::ContentTypes, spaces);
        let default = |n| format!("Default Extension=\"q{n:x}\" ContentType=\"x\"");
        fill(CT, "Types", spaces.filling(count, &default));
    }
    let mut map = block_map(&unsigned, crypto::Hash::Sha256, false);
    if filled {
        let end = "</BlockMap>";
        assert!(map.contains(end));
        map = map.replace(end, &format!("<!--{}-->{end}", "t".repeat(2_300_000)));
    }
    let at: &mut Part = unsigned.iter_mut().find(|part| part.name == BM).unwrap();
    *at = part(BM, map.as_bytes(), true);
    let package = |certificates: Vec<Vec<u8>>| {
        let held = [vec![der.clone()], certificates].concat();
        let sign = |content| failure_certificates::signed_over(&id, content, &held, vec![]);
        bundle_report_figures::finish(unsigned.clone(), false, &sign).0
    };
    let plain = package(vec![common.clone()]);
    let waiting: Vec<_> = (0..waits).map(|n| package(own(n))).collect();
    let mut packages: Vec<&[u8]> = vec![&plain; members - waits];
    packages.extend(waiting.iter().map(Vec::as_slice));
    let held = [der.clone(), common];
    let sign = |content| failure_certificates::signed_over(&id, content, &held, vec![]);
    let (file, _) = bundle_report_figures::bundle_of_these(&packages, "", "", &sign);
    // Reports, signature checks and path-build calls: of the bundle and a plain
    // package alike, of one with a path of its own, and of one that waits.
    let plain = members - waits + 1;
    let pass = |cleared, failing| {
        [
            plain + cleared + failing,
            plain * 5 + cleared * 7 + failing * 6,
            plain + 2 * (cleared + failing),
        ]
    };
    let without_revocation = [plain + waits, plain * 3 + waits * 4, plain + 2 * waits];
    let passes = (0..=waits).map(|cleared| pass(cleared, usize::from(cleared < waits)));
    let spends = passes.fold(without_revocation, |all, one| {
        core::array::from_fn(|at| all[at] + one[at])
    });
    let [reports, checks, calls] = spends;
    Input {
        file,
        crls: vec![
            full_crl(&forge::name("I"), ISSUER),
            full_crl(&forge::name("R"), 3),
        ],
        fetched: (0..waits)
            .map(|n| full_crl(&forge::name(&format!("M {n}")), 4))
            .collect(),
        spends: Some([reports, reports, checks, 0, calls]),
        most: Some(408 << 20),
        ..Input::default()
    }
}

/// Row g: a `.wsf` of one signature, whose text is `filled`, or short, and the CRLs a source answers
/// with, one a request: beside `paths` certificates of the signer's issuer `I`, each
/// below a CA of its own, a CRL for each of these, all expired but the last path's two. So the
/// file is verified once before the first request, once without revocation and once an
/// answer. A search checks three signatures a path, of the 100 it may: 31 paths take
/// 62 answers, and so 64 passes, each of one report.
#[cfg(feature = "retrieval")]
fn read_again(filled: Option<Xml>, paths: u8) -> Input {
    const I: u8 = 2;
    const M: u8 = 4;
    let der = Cert::leaf("signer", 1, "I", I).der();
    let mut held = vec![der.clone()];
    let mut fetched = Vec::new();
    for n in 0..paths {
        let name = format!("M {n}");
        let mut issuer = Cert::ca("I", I, &name, M);
        issuer.serial = tlv(2, &[1 + n]);
        let mut above = Cert::ca(&name, M, "R", 3);
        above.serial = tlv(2, &[1 + n]);
        held.extend([issuer.der(), above.der()]);
        for (issuer, key) in [(name.as_str(), M), ("R", 3)] {
            let mark = Extension {
                extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4"),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(vec![2, 1, n]).unwrap(),
            };
            let expires = |crl: &mut x509_cert::crl::TbsCertList| {
                if n + 1 < paths {
                    crl.next_update = Some(tm(NOW - 10));
                }
            };
            let issuer = forge::name(issuer);
            fetched.push(crate::trust::crl_under(&issuer, key, vec![mark], expires));
        }
    }
    let (declared, elements) = match filled {
        Some(xml) => xml.filling(most(Reader::Wsf, xml), &|_| "x".into()),
        None => (String::new(), "<x/>".into()),
    };
    let body = format!("<job{declared}>{elements}</job>\r\n");
    let id = identity_of(&Signs { der, key: 1 });
    let sign =
        |content: &[u8]| failure_certificates::signed_over(&id, content.to_vec(), &held, vec![]);
    // Each pass but that without revocation, which ends at the first path, tries each
    // path and checks the CRL of `I` and those answered so far.
    let paths = usize::from(paths);
    let passes = 2 * paths + 1;
    let checks = passes * (1 + 3 * paths + 1) + (0..passes).sum::<usize>();
    let without_revocation = 1 + 3;
    Input {
        file: wsh_fixtures::wsf_signed_by(&body, &sign),
        crls: vec![full_crl(&forge::name("I"), I)],
        fetched,
        spends: Some([
            passes + 1,
            passes + 1,
            checks + without_revocation,
            0,
            passes * 2 * paths + 2,
        ]),
        ..Input::default()
    }
}

type Row = (&'static str, Box<dyn Fn() -> Input>);

fn rows() -> Vec<Row> {
    #[cfg_attr(not(feature = "retrieval"), allow(unused_mut))]
    let mut rows: Vec<Row> = vec![
        ("(a) 1 signature", Box::new(|| signatures(1, WHOLE))),
        // As many CRLs as the command line loads.
        (
            "(a) 1 signature beside 64 CRLs",
            Box::new(|| signatures(1, SIXTY_FOUR_CRLS)),
        ),
        (
            "(a) 64 signatures beside 64 CRLs",
            Box::new(|| signatures(64, SIXTY_FOUR_CRLS)),
        ),
        ("(a) 4 signatures", Box::new(|| signatures(4, WHOLE))),
        ("(a) 64 signatures", Box::new(|| signatures(64, WHOLE))),
        ("(b) 1 RDP signer", Box::new(|| rdp(1, WHOLE))),
        ("(b) 64 RDP signers", Box::new(|| rdp(64, WHOLE))),
        // Those of three issuers and the other seven.
        (
            "(b) 64 RDP signers beside 64 CRLs",
            Box::new(|| {
                let crls = 19;
                rdp(
                    64,
                    Size {
                        crls,
                        ..SIXTY_FOUR_CRLS
                    },
                )
            }),
        ),
        (
            "(c) dNSName subtrees",
            Box::new(|| subtrees(Names::Dns, (250, 245))),
        ),
        (
            "(c) rfc822Name subtrees",
            Box::new(|| subtrees(Names::Email, (250, 245))),
        ),
        (
            "(d) 64 RDP signers of one usage",
            Box::new(|| named(64, false)),
        ),
        (
            "(d) 1 RDP signer whose last usage verifies",
            Box::new(|| named(1, true)),
        ),
        (
            "(d) 64 RDP signers whose last usage verifies",
            Box::new(|| named(64, true)),
        ),
        // 12 MB, as much as an RDP file holds.
        (
            "(e) 64 RDP signers beside 9-octet extensions",
            Box::new(|| long_beside(64, 12_450_000)),
        ),
    ];
    #[cfg(feature = "retrieval")]
    rows.extend([
        (
            "(f) a bundle of 15 verified four times",
            Box::new(|| asked(15, 2, true)) as Box<dyn Fn() -> Input>,
        ),
        (
            "(g) a WSF verified 64 times",
            Box::new(|| {
                let (octets, prefixes) = (66_000_000, 2_000);
                read_again(Some(Xml::TwoNames { octets, prefixes }), 31)
            }),
        ),
    ]);
    rows
}

/// The slowest files with `reports` alone, each in a process of its own: each
/// verifies, spends what its row says and holds no more memory than
/// `docs/verification-budgets.md` allows. The time is printed, without
/// webpki's comparison, and compared with the bound there by hand. `RSSIG_FIGURE_ONLY=<text>` runs only the
/// rows whose name contains the text:
///
/// `(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(a) 1 signature" cargo test --release --locked -p rssig-engine --features retrieval --lib slowest_files_figures -- --ignored --nocapture)`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn slowest_files_figures() {
    let only = std::env::var("RSSIG_FIGURE_ONLY").unwrap_or_default();
    let rows: Vec<Box<dyn Fn()>> = rows()
        .into_iter()
        .filter(|(what, _)| what.contains(&only))
        .map(|(what, make)| Box::new(move || print_held(what, &make, false)) as Box<dyn Fn()>)
        .collect();
    assert!(
        !rows.is_empty(),
        "RSSIG_FIGURE_ONLY={only:?} matches no row"
    );
    let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
    let test = "tests::held_memory::slowest::slowest_files_figures";
    crate::trust::each_in_its_own_process(test, &rows);
}

/// The files of [`rows`], in small, verify and spend what they say, so that
/// one refused early, or that spends less than its row is for, does not pass
/// for a slow one.
#[test]
fn the_slowest_files_spend_what_their_rows_say() {
    const SHARED: Size = Size {
        shared: true,
        ..SMALL
    };
    let mut inputs = vec![
        ("a", signatures(2, SMALL)),
        ("a, shared", signatures(2, SHARED)),
        ("b", rdp(1, SMALL)),
        ("b, shared", rdp(2, SHARED)),
        ("c, dNSName", subtrees(Names::Dns, (3, 2))),
        ("c, rfc822Name", subtrees(Names::Email, (3, 2))),
        ("e", long_beside(2, 10_000)),
    ];
    #[cfg(feature = "retrieval")]
    inputs.extend([
        ("f", asked(4, 2, false)),
        ("g", read_again(None, 2)),
        // The most passes there are, of a short file.
        ("g, 64 passes", read_again(None, 31)),
    ]);
    for (what, input) in &mut inputs {
        let mut store = TrustStore::default();
        if input.roots.is_empty() {
            input.roots.push(root());
        }
        for der in &input.roots {
            store.add_roots(der).unwrap();
        }
        for crl in &input.crls {
            store.add_crl(crl).unwrap();
        }
        let options = opts(Some(&store), !input.crls.is_empty());
        let budget = bundle_report_figures::budget(false);
        let format = format_of(&input.file);
        #[cfg(feature = "retrieval")]
        if !input.fetched.is_empty() {
            let mut source = OneARound::new(core::mem::take(&mut input.fetched));
            crate::retrieval::retrieve(&input.file, None, &options, &mut source, &budget).unwrap();
            assert_eq!(Some(spent(&budget)), input.spends, "{what}");
            continue;
        }
        crate::verify::verify_inner_budget(&input.file, &options, format, &budget).unwrap();
        assert_eq!(Some(spent(&budget)), input.spends, "{what}");
    }
}
