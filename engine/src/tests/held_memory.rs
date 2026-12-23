//! What a whole verification holds, on the costliest files and stores found
//! (LIMIT-T049): the figures of `docs/tasks/limit-t049.md`, and the inputs
//! that make them.
use super::*;
use crate::trust::path_forge::{self as forge, Cert, tlv};
use rdp_fixtures::{frame, signer as rdp_signer};
use x509_cert::ext::Extension;

/// The least octets one element of a report's lists takes in a certificate,
/// by kind: what makes a report longest for its certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// RDNs of one attribute, whose type is three octets, the fewest one
    /// has, and value a NULL: 11 octets.
    Rdns,
    /// RDNs of `CN=` with an empty UTF8String: 11 octets, as LIMIT-T018 used.
    EmptyCns,
    /// RDNs of `CN=` with one letter: 12 octets.
    Cns,
    /// RDNs of 40 attributes each, of three-octet types and two-octet values: 11
    /// octets an attribute.
    Attributes,
    /// Extensions of a three-octet type and no value: 9 octets.
    Extensions,
    /// Purposes of three octets in one extKeyUsage: 5 octets.
    Purposes,
    /// Distinct URIs of two octets in one point of a cRLDistributionPoints: 4
    /// octets.
    Uris,
}
const SHAPES: [Shape; 7] = [
    Shape::Rdns,
    Shape::EmptyCns,
    Shape::Cns,
    Shape::Attributes,
    Shape::Extensions,
    Shape::Purposes,
    Shape::Uris,
];

/// A Name of about `octets` octets in `shape`, told apart by `mark`.
fn long_name(shape: Shape, mark: &str, octets: usize) -> Vec<u8> {
    let one = match shape {
        Shape::Rdns => vec![0x31, 9, 0x30, 7, 6, 3, 0x2a, 3, 4, 5, 0],
        Shape::Cns => vec![0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, b'a'],
        Shape::Attributes => {
            let attributes =
                (0..40u8).flat_map(|n| [0x30, 9, 6, 3, 0x2a, 3, 4, 0x0c, 2, b'A' + n, b'a']);
            tlv(0x31, &attributes.collect::<Vec<_>>())
        }
        _ => vec![0x31, 9, 0x30, 7, 6, 3, 0x55, 4, 3, 0x0c, 0],
    };
    let own = forge::name(mark);
    tlv(0x30, &[&own[2..], &one.repeat(octets / one.len())].concat())
}

/// A cRLDistributionPoints of one point that names `octets / 4` distinct URIs.
fn uris(octets: usize) -> Vec<u8> {
    let names: Vec<u8> = (0..octets / 4)
        .flat_map(|n| [0x86, 2, (n / 128) as u8, (n % 128) as u8])
        .collect();
    let point = tlv(0x30, &tlv(0xa0, &tlv(0xa0, &names)));
    forge::extension(&forge::id_ce(31), false, &tlv(0x30, &point))
}

/// The most octets of a certificate the path builder reads, but for the 600
/// or so of its other fields.
const ROOM: usize = 64_800;

/// `cert`, which no path goes through, filled to about `octets` in `shape`.
fn filled(shape: Shape, mark: &str, octets: usize) -> Vec<u8> {
    let mut cert = Cert::ca(mark, 5, "another", 5);
    match shape {
        Shape::Extensions => {
            for _ in 0..octets / 9 {
                cert = cert.with(vec![0x30, 7, 6, 3, 0x2a, 3, 4, 4, 0]);
            }
        }
        Shape::Purposes => {
            let purposes: Vec<&[u8]> = vec![&[0x2a, 3, 4]; octets / 5];
            cert = cert.with(forge::eku(&purposes));
        }
        Shape::Uris => cert = cert.with(uris(octets)),
        _ => {
            cert.subject = long_name(shape, mark, octets / 2);
            cert.issuer = long_name(shape, "of none", octets / 2);
        }
    }
    cert.der()
}

/// A certificate and the key that signs with it.
struct Signs {
    der: Vec<u8>,
    key: u8,
}

fn identity_of(signs: &Signs) -> Identity {
    let root = identity();
    Identity {
        key: forge::key(signs.key),
        cert: crate::oid::certificate_from_der(&signs.der).unwrap(),
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    }
}

/// An Authenticode SignedData over `base_pe(true)` by `signer`, whose
/// certificate set is `certificates`, with `nested` in it.
fn authenticode(signer: &Signs, certificates: &[Vec<u8>], nested: &[Vec<u8>]) -> Vec<u8> {
    let content = image_content(&base_pe(true), true, None);
    let body = der::one(&content, 0x30).unwrap().body.to_vec();
    let unsigned = if nested.is_empty() {
        vec![]
    } else {
        vec![attr(cms::NESTED, nested.concat())]
    };
    let id = identity_of(signer);
    let si = signer_info(&id, &body, Some(cms::INDIRECT), vec![], unsigned);
    signed_data_parts(
        &[sha256_alg()],
        seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
        certificates.concat(),
        si,
    )
}

fn pe_of(signature: &[u8]) -> Vec<u8> {
    attach(base_pe(true), signature, true)
}

/// The root every path here ends at.
fn root() -> Vec<u8> {
    Cert::ca("R", 3, "R", 3).der()
}

/// A CRL of the CA `issuer`, DER, that says nothing.
fn full_crl(issuer: &[u8], key: u8) -> Vec<u8> {
    crate::trust::crl_under(issuer, key, vec![], |_| {})
}

/// A file and the CRLs of its store.
struct Input {
    file: Vec<u8>,
    crls: Vec<Vec<u8>>,
    /// Whether it is verified under `SignaturePolicy::Any`.
    any: bool,
}

/// The SignerInfo of an RDP file by the certificate `der`, of key 1.
fn rdp_info(der: &[u8]) -> Vec<u8> {
    let cert = crate::oid::certificate_from_der(der).unwrap();
    let sign = |b: &[u8]| {
        let signature: Signature = forge::key(1).sign(b);
        signature.to_der().as_bytes().to_vec()
    };
    rdp_signer(&cert, crypto::Hash::Sha256, false, sign, false)
}

/// An RDP file of these certificates and SignerInfos.
fn rdp_of(certificates: &[Vec<u8>], infos: Vec<u8>) -> Vec<u8> {
    let cms = signed_data_parts(
        &[sha256_alg()],
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 7, 1])]),
        certificates.concat(),
        infos,
    );
    frame(&cms).into_bytes()
}

/// (a) An RDP file of `signers` signers, each with a certificate of its own
/// of as many distinct distribution points' URIs as fit, which a CRL with an
/// issuingDistributionPoint has the search read, beside one that says they
/// are good: every signer's are kept until the last is verified.
fn rdp_points(signers: u16) -> Input {
    let mut certificates = Vec::new();
    let mut infos = Vec::new();
    for n in 0..signers {
        let mut leaf = Cert::leaf("signer", 1, "R", 3).with(uris(ROOM));
        leaf.serial = tlv(2, &[&[1][..], &n.to_be_bytes()].concat());
        let der = leaf.der();
        infos.extend(rdp_info(&der));
        certificates.push(der);
    }
    // Its one name is none of theirs.
    let point = Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28"),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(tlv(
            0x30,
            &tlv(0xa0, &tlv(0xa0, &[0x86, 1, b'a'])),
        ))
        .unwrap(),
    };
    let r = forge::name("R");
    Input {
        file: rdp_of(&certificates, infos),
        crls: vec![
            crate::trust::crl_under(&r, 3, vec![point], |_| {}),
            full_crl(&r, 3),
        ],
        any: false,
    }
}

/// (a) An RDP file of `signers` signers, each with a certificate of its own
/// under one issuer name as long as fits, that lists the three usages of
/// which the issuer allows the last, beside `crls` CRLs of that issuer; and
/// `others` more certificates no signer uses.
fn rdp_signers(signers: u16, crls: usize, others: usize) -> Input {
    let long = long_name(Shape::Cns, "issuer", ROOM);
    let usages: [&[u8]; 3] = [
        &[43, 6, 1, 5, 5, 7, 3, 3],
        &[43, 6, 1, 5, 5, 7, 3, 1],
        &[43, 6, 1, 4, 1, 130, 55, 54, 1, 2],
    ];
    let mut ca = Cert::ca("X", 2, "R", 3).with(forge::eku(&usages[2..]));
    ca.subject = long.clone();
    let mut certificates = vec![ca.der()];
    let mut infos = Vec::new();
    for n in 0..signers {
        let mut leaf = Cert::leaf("signer", 1, "X", 2);
        leaf.serial = tlv(2, &[&[1][..], &n.to_be_bytes()].concat());
        leaf.issuer = long.clone();
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(&usages);
        let der = leaf.der();
        infos.extend(rdp_info(&der));
        certificates.push(der);
    }
    certificates.extend((0..others).map(|n| filled(Shape::Rdns, &format!("{n}"), ROOM)));
    let mut held: Vec<_> = (0..crls)
        .map(|n| {
            let other = Extension {
                extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4"),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(vec![2, 1, n as u8]).unwrap(),
            };
            crate::trust::crl_under(&long, 2, vec![other], |_| {})
        })
        .collect();
    held.push(full_crl(&forge::name("R"), 3));
    Input {
        file: rdp_of(&certificates, infos),
        crls: held,
        any: false,
    }
}

/// A signature of (b): of a signer whose chain is of `cas` CAs under the root,
/// each certificate of two names in `shape` that `n` tells from another's.
fn chain(n: usize, cas: usize, shape: Shape, nested: &[Vec<u8>]) -> Vec<u8> {
    let name = |level: usize| match level {
        0 => forge::name("R"),
        level => long_name(shape, &format!("{n} {level}"), ROOM / 2),
    };
    let mut certificates: Vec<_> = (1..=cas)
        .map(|level| {
            let above = if level == 1 { 3 } else { 2 };
            let mut ca = Cert::ca("X", 2, "X", above);
            (ca.subject, ca.issuer) = (name(level), name(level - 1));
            ca.serial = tlv(2, &[1, level as u8]);
            ca.der()
        })
        .collect();
    let mut leaf = Cert::leaf("signer", 1, "X", if cas == 0 { 3 } else { 2 });
    (leaf.subject, leaf.issuer) = (name(cas + 1), name(cas));
    let der = leaf.der();
    certificates.push(der.clone());
    authenticode(&Signs { der, key: 1 }, &certificates, nested)
}

/// (b) A PE of `signatures` plain signatures, 63 of them nested in the first,
/// each with a chain of its own of a signer and `cas` CAs, every certificate
/// as long as it can be, of two names in `shape`.
fn chains(signatures: usize, cas: usize, shape: Shape) -> Input {
    let nested: Vec<_> = (1..signatures).map(|n| chain(n, cas, shape, &[])).collect();
    Input {
        file: pe_of(&chain(0, cas, shape, &nested)),
        crls: vec![],
        any: false,
    }
}

/// (e) A PE of one short signature that verifies and `failing` nested in it,
/// each with a chain as (b)'s that fails for want of a CRL, which
/// `SignaturePolicy::Any` sets aside with its failure.
fn failures_set_aside(failing: usize) -> Input {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let nested: Vec<_> = (0..failing).map(|n| chain(n, 6, Shape::Cns, &[])).collect();
    let primary = authenticode(
        &Signs {
            der: der.clone(),
            key: 1,
        },
        &[der],
        &nested,
    );
    Input {
        file: pe_of(&primary),
        crls: vec![full_crl(&forge::name("R"), 3)],
        any: true,
    }
}

/// (c) A PE of one signature by a short certificate under the root, beside
/// `count` certificates of `octets` octets in `shape` that no path goes
/// through; the path builder does not read one longer than [`ROOM`].
fn unused(count: usize, octets: usize, shape: Shape) -> Input {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let mut certificates = vec![der.clone()];
    certificates.extend((0..count).map(|n| filled(shape, &format!("{n}"), octets)));
    Input {
        file: pe_of(&authenticode(&Signs { der, key: 1 }, &certificates, &[])),
        crls: vec![full_crl(&forge::name("R"), 3)],
        any: false,
    }
}

/// What fills a CRL of (d).
#[derive(Clone, Copy, Debug)]
enum Filling {
    /// Its issuer's name, in this shape.
    Issuer(Shape),
    /// Entries of a one-octet serial and nothing else.
    Entries,
    /// Entries with a reasonCode.
    Reasons,
    /// Extensions of a three-octet type and no value.
    Extensions,
    /// One extension.
    Extension,
    /// The empty URIs of an issuingDistributionPoint's fullName: two octets
    /// each. What reading them holds is LIMIT-T054's.
    EmptyUris,
}

/// (d) One short signature beside `count` CRLs of about `octets` octets each,
/// of the signer's issuer but for those a name fills.
fn stored(count: usize, octets: usize, filling: Filling) -> Input {
    let short = forge::name("R");
    let extension = |oid: &str, value: &[u8]| Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let mut crls: Vec<_> = (0..count)
        .map(|n| {
            let number = extension("1.2.3.4", &[2, 1, n as u8]);
            let entries = |each: usize, with: Option<Vec<Extension>>| {
                let revoked = |at: usize| x509_cert::crl::RevokedCert {
                    serial_number: SerialNumber::new(&(at as u32 + 1_000).to_be_bytes()[1..])
                        .unwrap(),
                    revocation_date: Time::UtcTime(
                        ::der::asn1::UtcTime::from_unix_duration(Duration::from_secs(NOW - 60))
                            .unwrap(),
                    ),
                    crl_entry_extensions: with.clone(),
                };
                (0..octets / each).map(revoked).collect::<Vec<_>>()
            };
            match filling {
                Filling::Issuer(shape) => {
                    let issuer = long_name(shape, &format!("{n}"), octets);
                    crate::trust::crl_under(&issuer, 5, vec![number], |_| {})
                }
                Filling::Entries => crate::trust::crl_under(&short, 3, vec![number], |tbs| {
                    tbs.revoked_certificates = Some(entries(22, None));
                }),
                Filling::Reasons => crate::trust::crl_under(&short, 3, vec![number], |tbs| {
                    let reason = extension("2.5.29.21", &[10, 1, 1]);
                    tbs.revoked_certificates = Some(entries(36, Some(vec![reason])));
                }),
                Filling::Extensions => {
                    let empty = extension("1.2.3.4", &[]);
                    let filler = vec![empty; octets / 9];
                    crate::trust::crl_under(&short, 3, [vec![number], filler].concat(), |_| {})
                }
                Filling::Extension => {
                    let filler = extension("1.2.3.5", &vec![0; octets]);
                    crate::trust::crl_under(&short, 3, vec![number, filler], |_| {})
                }
                Filling::EmptyUris => {
                    let names = tlv(0xa0, &tlv(0xa0, &[0x86, 0].repeat(octets / 2)));
                    let mut point = extension("2.5.29.28", &tlv(0x30, &names));
                    point.critical = true;
                    crate::trust::crl_under(&short, 3, vec![number, point], |_| {})
                }
            }
        })
        .collect();
    crls.push(full_crl(&short, 3));
    Input {
        crls,
        ..unused(0, 0, Shape::Rdns)
    }
}

/// Counts the octets of what a decoded value or a report holds by its lists,
/// boxes and texts, and refuses a list with room for more than it holds.
#[derive(Default)]
struct Room(usize);

impl Room {
    fn list<T>(&mut self, list: &Vec<T>, what: &str) {
        assert_eq!(list.capacity(), list.len(), "{what} has room to spare");
        self.0 += list.capacity() * size_of::<T>();
    }

    /// A text, whose room may be a few octets more than it needs.
    fn text(&mut self, text: &String) {
        self.0 += text.capacity();
    }

    fn name(&mut self, name: Name) {
        self.list(&name.0, "a decoded name");
        for rdn in name.0 {
            let attributes = rdn.0.into_vec();
            self.list(&attributes, "a decoded RDN");
            self.0 += attributes
                .iter()
                .map(|attribute| attribute.value.value().len())
                .sum::<usize>();
        }
    }

    fn extensions(&mut self, extensions: Option<Vec<Extension>>) {
        let Some(extensions) = extensions else { return };
        self.list(&extensions, "a decoded list of extensions");
        self.0 += extensions
            .iter()
            .map(|extension| extension.extn_value.as_bytes().len())
            .sum::<usize>();
    }

    fn reported_name(&mut self, name: &crate::domain::DistinguishedName) {
        self.text(&name.display);
        for texts in [
            &name.common_names,
            &name.organizations,
            &name.organizational_units,
            &name.countries,
        ] {
            self.list(texts, "the texts of a type");
            texts.iter().for_each(|text| self.text(text));
        }
        self.list(&name.rdns, "a reported name");
        for rdn in &name.rdns {
            self.list(rdn, "a reported RDN");
            for attribute in rdn {
                self.text(&attribute.oid);
                attribute.value.iter().for_each(|text| self.text(text));
                self.text(&attribute.asn1_tag);
                self.text(&attribute.raw_value_hex);
            }
        }
    }

    fn reported_extensions(&mut self, extensions: &Vec<crate::domain::ExtensionReport>) {
        self.list(extensions, "the reported extensions");
        for extension in extensions {
            self.text(&extension.oid);
            self.text(&extension.value_der_hex);
        }
    }
}

/// What a certificate and its report hold is a small multiple of its octets,
/// whatever fills it, and so is it for a CRL: their lists have the room they
/// need, where one of a single attribute had room for four (LIMIT-T049). The
/// lists of a certificate's report that do not grow with it are not counted.
#[test]
fn what_is_decoded_and_reported_holds_no_room_to_spare() {
    // The most found are 8.7 and 17.7 times, on a 64-bit target.
    let (decoded_times, reported_times) = (9, 18);
    let held = |what: &str, room: Room, octets: usize, times: usize| {
        assert!(
            room.0 <= times * octets,
            "{what} holds {} octets of {octets}, {:.1} times",
            room.0,
            room.0 as f64 / octets as f64
        );
    };
    for shape in SHAPES {
        let der = filled(shape, "long", 20_000);
        let certificate = crate::report::DecodedCertificate::decode(&der).unwrap();
        let report = certificate.report();
        let mut room = Room::default();
        room.text(&report.der_hex);
        room.reported_name(&report.subject);
        room.reported_name(&report.issuer);
        room.reported_extensions(&report.extensions);
        if let Some(usage) = &report.extended_key_usage {
            room.list(&usage.usages, "the reported purposes");
            usage.usages.iter().for_each(|usage| room.text(&usage.oid));
        }
        held(
            &format!("the report of {shape:?}"),
            room,
            der.len(),
            reported_times,
        );
        let tbs = crate::oid::certificate_from_der(&der)
            .unwrap()
            .tbs_certificate;
        let mut room = Room::default();
        room.name(tbs.subject);
        room.name(tbs.issuer);
        room.extensions(tbs.extensions);
        held(&format!("{shape:?}"), room, der.len(), decoded_times);
    }
    let fillings = SHAPES[..4].iter().map(|shape| Filling::Issuer(*shape));
    for filling in fillings.chain([
        Filling::Entries,
        Filling::Reasons,
        Filling::Extensions,
        Filling::Extension,
    ]) {
        let der = stored(1, 20_000, filling).crls.remove(0);
        let crl = crate::oid::crl_from_der(&der).unwrap();
        let report = crate::domain::CrlReport::parse(&der).unwrap();
        let mut room = Room::default();
        room.reported_name(&report.issuer);
        room.reported_extensions(&report.extensions);
        held(
            &format!("the report of a CRL, {filling:?}"),
            room,
            der.len(),
            reported_times,
        );
        let tbs = crl.tbs_cert_list;
        let mut room = Room::default();
        room.name(tbs.issuer);
        room.extensions(tbs.crl_extensions);
        if let Some(entries) = tbs.revoked_certificates {
            room.list(&entries, "a decoded CRL");
            for entry in entries {
                room.0 += entry.serial_number.as_bytes().len();
                room.extensions(entry.crl_entry_extensions);
            }
        }
        held(
            &format!("a CRL, {filling:?}"),
            room,
            der.len(),
            decoded_times,
        );
    }
}

/// Giving back the room its lists do not need changes nothing a decoded
/// certificate or CRL holds, nor its order: each is what x509-cert decodes, for
/// every committed one that x509-cert reads without help and one of each
/// shape and filling here (LIMIT-T049).
#[test]
fn a_decoded_certificate_and_crl_are_x509_certs_own() {
    use ::der::Decode;
    let (mut certificates, mut crls) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(generated_fixtures::fixtures_dir()).unwrap() {
        let path = entry.unwrap().path();
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("der") => certificates.push(std::fs::read(&path).unwrap()),
            Some("crl") => crls.push(std::fs::read(&path).unwrap()),
            _ => {}
        }
    }
    certificates.extend(SHAPES.map(|shape| filled(shape, "long", 2_000)));
    for filling in [
        Filling::Issuer(Shape::Attributes),
        Filling::Entries,
        Filling::Reasons,
        Filling::Extensions,
    ] {
        crls.push(stored(1, 2_000, filling).crls.remove(0));
    }
    let mut compared = [0; 2];
    for der in certificates {
        if let (Ok(ours), Ok(own)) = (
            crate::oid::certificate_from_der(&der),
            Certificate::from_der(&der),
        ) {
            assert_eq!(ours, own);
            compared[0] += 1;
        }
    }
    for der in crls {
        if let (Ok(ours), Ok(own)) = (
            crate::oid::crl_from_der(&der),
            x509_cert::crl::CertificateList::from_der(&der),
        ) {
            assert_eq!(ours, own);
            compared[1] += 1;
        }
    }
    assert!(
        compared[0] > 10 && compared[1] > 100,
        "only {compared:?} were compared"
    );
}

/// The report of `input`'s verification under today's counters, how many
/// certificate reports it built, and the most decoded certificates it held at
/// once.
fn verified(
    input: &Input,
    format: crate::format::Format,
) -> (crate::domain::VerificationBundle, usize, isize) {
    use crate::report::{DECODED_HELD, REPORTS_BUILT};
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    for crl in &input.crls {
        store.add_crl(crl).unwrap();
    }
    REPORTS_BUILT.with(|built| built.set(0));
    DECODED_HELD.with(|held| held.set((0, 0)));
    let bundle = crate::verify::verify_inner_budget(
        &input.file,
        &opts(Some(&store), !input.crls.is_empty()),
        format,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    let (left, most) = DECODED_HELD.with(core::cell::Cell::get);
    assert_eq!(left, 0, "a decoded certificate outlived its verification");
    (bundle, REPORTS_BUILT.with(core::cell::Cell::get), most)
}

/// A signature holds one report of each certificate its SignedData carries:
/// that its signer and its path hold, but for the configured root's, is the
/// one `embedded_certificates` lists, where the list held a second (LIMIT-T049).
/// Compared by address, for a PE of two signatures and an RDP file of two
/// signers.
#[test]
fn a_signature_holds_one_report_of_each_certificate() {
    use crate::format::Format;
    use alloc::sync::Arc;
    // Two signatures of a signer and two CAs each; two signers, their issuer
    // and a certificate neither uses in one SignedData.
    for (input, format, certificates, sets) in [
        (chains(2, 2, Shape::Cns), Format::Pe, 3, 2),
        (rdp_signers(2, 1, 1), Format::Rdp, 4, 1),
    ] {
        let (bundle, built, _) = verified(&input, format);
        assert_eq!(bundle.signatures.len(), 2);
        for (index, signature) in bundle.signatures.iter().enumerate() {
            let listed = &signature.embedded_certificates;
            assert_eq!(listed.len(), certificates);
            let is_listed = |report: &Arc<crate::domain::CertificateReport>| {
                listed.iter().any(|one| Arc::ptr_eq(one, report))
            };
            assert!(
                is_listed(&signature.certificate),
                "signature {index} holds a second report of its signer"
            );
            let (_, below) = signature
                .trust
                .as_ref()
                .unwrap()
                .chain
                .split_last()
                .unwrap();
            assert!(
                below.iter().all(is_listed),
                "signature {index} holds a second report of a certificate of its path"
            );
        }
        // And the root's, one for the file.
        assert_eq!(built, certificates * sets + 1);
    }
}

/// The report of the configured root a path ends at is the store's, the one
/// exception: a file that carries the root lists a report of its own of it,
/// equal and not the same. The signer's is the list's without a trust store
/// too, so `Arc::get_mut` gives no way to change it in place
/// (docs/library.md, "A signature's certificate reports are shared").
#[test]
fn a_carried_root_has_its_own_report_and_the_signer_never_has() {
    use crate::{format::Format, report::REPORTS_BUILT};
    use alloc::sync::Arc;
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let certificates = [der.clone(), root()];
    let input = Input {
        file: pe_of(&authenticode(&Signs { der, key: 1 }, &certificates, &[])),
        crls: vec![],
        any: false,
    };
    let (bundle, built, _) = verified(&input, Format::Pe);
    let signature = &bundle.signatures[0];
    let (listed, chain) = (
        &signature.embedded_certificates,
        &signature.trust.as_ref().unwrap().chain,
    );
    assert_eq!((listed.len(), chain.len(), built), (2, 2, 3));
    assert!(Arc::ptr_eq(&listed[0], &chain[0]));
    assert!(!Arc::ptr_eq(&listed[1], &chain[1]));
    let json = |report: &Arc<_>| serde_json::to_value::<&crate::domain::CertificateReport>(report);
    assert_eq!(json(&listed[1]).unwrap(), json(&chain[1]).unwrap());

    REPORTS_BUILT.with(|built| built.set(0));
    let mut bundle = crate::verify::verify_inner_budget(
        &input.file,
        &opts(None, false),
        Format::Pe,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    let signature = &mut bundle.signatures[0];
    assert!(signature.trust.is_none());
    assert_eq!(REPORTS_BUILT.with(core::cell::Cell::get), 2);
    assert!(Arc::ptr_eq(
        &signature.certificate,
        &signature.embedded_certificates[0]
    ));
    assert!(Arc::get_mut(&mut signature.certificate).is_none());
}

/// The decoded certificates of a signature are dropped once its reports are
/// made, before the signatures nested in it are read: a file of four holds no
/// more of them at once than a file of one (LIMIT-T049).
#[test]
fn a_verified_signature_drops_its_decoded_certificates() {
    let held = |signatures| {
        let input = chains(signatures, 2, Shape::Cns);
        verified(&input, crate::format::Format::Pe).2
    };
    let one = held(1);
    assert!(one >= 3, "{one} decoded certificates were counted");
    assert_eq!(held(4), one);
}

/// Each certificate is dropped decoded as its report is made, so listing many
/// that no path goes through never holds them all in both forms, which would
/// take a file of them over 40 times its octets (LIMIT-T049): as each report is
/// built, the reports so far and the certificates still decoded are together
/// no more than the certificates and a few.
#[test]
fn a_certificate_is_not_held_decoded_beside_its_report() {
    use crate::{format::Format, report::DECODED_AND_REPORTED};
    // With the signer's, and for the RDP file its issuer's.
    for (input, format, certificates) in [
        (unused(20, 600, Shape::Cns), Format::Pe, 21),
        (rdp_signers(1, 1, 20), Format::Rdp, 22),
    ] {
        DECODED_AND_REPORTED.with(|most| most.set(0));
        let (bundle, ..) = verified(&input, format);
        let listed = bundle.signatures[0].embedded_certificates.len();
        assert_eq!(listed, certificates);
        let most = DECODED_AND_REPORTED.with(core::cell::Cell::get);
        // The root, and the certificate being listed, in both forms, and
        // those of the path, whose reports its result holds already.
        assert!(
            (certificates..=certificates + 6).contains(&most),
            "{most} forms of {certificates} certificates were held together, {format:?}"
        );
    }
}

/// The input that keeps the most of a certificate's distribution points has
/// each signer's names read, none left out as a repeat.
#[test]
fn the_signers_of_many_points_have_them_all_read() {
    crate::trust::point_names_read();
    let (bundle, ..) = verified(&rdp_points(2), crate::format::Format::Rdp);
    assert_eq!(bundle.signatures.len(), 2);
    assert_eq!(crate::trust::point_names_read(), 2 * (ROOM / 4));
}

/// Verifies what `make` makes with the counters of today, or with none but
/// the 64 reports, and prints what it took: the time, and how much of it the
/// test build spent comparing its searches with webpki's; the peak memory of
/// the process while it verified, less what it held before it read the file
/// and the store, so with both; that as a multiple of their octets; and what
/// refused it. MB and KB are of 2^20 and 2^10 octets. The input is made by
/// another process, which leaves no memory here that a verification could
/// reuse, and the peak is counted from when the store is loaded, as loading
/// a CRL takes more than holding it.
#[cfg(feature = "path-differential")]
fn print_held(what: &str, make: &dyn Fn() -> Input, counters: bool) {
    use crate::{format::Format, verify::budget::Budget};
    const HELD: &str = "RSSIG_FIGURE_INPUT";
    let Ok(at) = std::env::var(HELD) else {
        let at = std::env::temp_dir().join(format!("rssig-held-{}", std::process::id()));
        std::fs::create_dir(&at).unwrap();
        let input = make();
        std::fs::write(at.join("file"), &input.file).unwrap();
        if input.any {
            std::fs::write(at.join("any"), "").unwrap();
        }
        for (n, crl) in input.crls.iter().enumerate() {
            std::fs::write(at.join(format!("{n}.crl")), crl).unwrap();
        }
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(arguments)
            .env(HELD, &at)
            .status()
            .unwrap();
        std::fs::remove_dir_all(&at).unwrap();
        // One that ran out of memory says so itself.
        if !run.success() {
            std::println!("{what}, {counters}: no searches in it: {run}");
        }
        return;
    };
    let read = |name: &str| std::fs::read(std::path::Path::new(&at).join(name));
    // Of the process, in octets, from the fields `/proc` gives in KB.
    let status = |field: &str| {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with(field)).unwrap();
        let kilobytes: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        kilobytes * 1024
    };
    let empty = status("VmRSS");
    let file = read("file").unwrap();
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    let mut crls = 0;
    while let Ok(crl) = read(&format!("{}.crl", store.crl_count())) {
        store.add_crl(&crl).unwrap();
        crls += crl.len();
    }
    let format = if file.starts_with(b"MZ") {
        Format::Pe
    } else {
        Format::Rdp
    };
    let budget = if counters {
        Budget::default()
    } else {
        Budget {
            reports: crate::verify::budget::Counter::new("reports", 64),
            ..Budget::unlimited()
        }
    };
    let mut options = opts(Some(&store), crls > 0);
    if read("any").is_ok() {
        options.signatures = crate::domain::SignaturePolicy::Any;
    }
    // Counts the peak again from here.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let loaded = status("VmHWM") - empty;
    crate::trust::time_compared();
    let start = std::time::Instant::now();
    let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
    let took = start.elapsed();
    let (peak, compared) = (status("VmHWM") - empty, crate::trust::time_compared());
    let said = match result {
        Ok(bundle) => format!("{} signatures good", bundle.signatures.len()),
        Err(error) => {
            use crate::domain::{ErrorCode, Stage, VerificationError};
            let error =
                VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
            format!(
                "{:?} {}",
                error.code,
                error
                    .details
                    .get("resource")
                    .unwrap_or(&error.message.as_str().into())
            )
        }
    };
    std::println!(
        "{what}, {}: file {} KB, CRLs {} KB: searches in {took:.2?}, \
         {compared:.2?} of it webpki's, holds {} MB ({} loaded), {:.1} times, {said}",
        if counters { "today's" } else { "none" },
        file.len() / 1024,
        crls / 1024,
        peak >> 20,
        loaded >> 20,
        peak as f64 / (file.len() + crls) as f64,
    );
}

/// `cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture`
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn held_memory_figures() {
    type Row = (String, Box<dyn Fn() -> Input>);
    let mut inputs: Vec<Row> = vec![
        (
            "(a) 64 RDP signers".into(),
            Box::new(|| rdp_signers(64, 62, 0)),
        ),
        (
            "(a) and 50 other certificates".into(),
            Box::new(|| rdp_signers(64, 62, 50)),
        ),
        (
            "(a) 1 RDP signer and 112 other certificates".into(),
            Box::new(|| rdp_signers(1, 1, 112)),
        ),
    ];
    inputs.push((
        "(a) 64 RDP signers of 16,200 distribution point names".into(),
        Box::new(|| rdp_points(64)),
    ));
    for shape in [Shape::Rdns, Shape::Cns, Shape::Attributes] {
        inputs.push((
            format!("(b) 64 chains of 7, {shape:?}"),
            Box::new(move || chains(64, 6, shape)),
        ));
        inputs.push((
            format!("(b) 36 chains of 7, {shape:?}"),
            Box::new(move || chains(36, 6, shape)),
        ));
    }
    // Under the 1 MB from which a file is held to the bound, and over it.
    for signatures in [1, 3] {
        inputs.push((
            format!("(b) {signatures} chains of 7, Cns"),
            Box::new(move || chains(signatures, 6, Shape::Cns)),
        ));
    }
    for shape in SHAPES {
        inputs.push((
            format!("(c) 250 unused, {shape:?}"),
            Box::new(move || unused(250, ROOM, shape)),
        ));
    }
    // As many octets of them as today's counters let through.
    inputs.push((
        "(c) 21 unused of 1 MB, Cns".into(),
        Box::new(|| unused(21, 1_000_000, Shape::Cns)),
    ));
    // As many as the 128 MiB the command line reads hold.
    inputs.push((
        "(c) 2,050 unused, Cns".into(),
        Box::new(|| unused(2_050, ROOM, Shape::Cns)),
    ));
    // CRLs a search judges, which are kept decoded, by an RDP file of one
    // signer.
    inputs.push((
        "(d) 62 CRLs of the signer's issuer".into(),
        Box::new(|| rdp_signers(1, 62, 0)),
    ));
    // What a failure holds is not bounded by LIMIT-T049 but LIMIT-T053's.
    inputs.push((
        "(e) 16 failures set aside".into(),
        Box::new(|| failures_set_aside(16)),
    ));
    for (count, octets, filling) in [
        (62, ROOM, Filling::Issuer(Shape::Rdns)),
        (62, ROOM, Filling::Issuer(Shape::Cns)),
        (3, 8_000_000, Filling::Issuer(Shape::Rdns)),
        (3, 8_000_000, Filling::Issuer(Shape::Cns)),
        (3, 8_000_000, Filling::Entries),
        (3, 8_000_000, Filling::Reasons),
        (3, 8_000_000, Filling::Extensions),
        (3, 8_000_000, Filling::Extension),
        // What reading an issuingDistributionPoint holds is not bounded by
        // LIMIT-T049 but LIMIT-T054's.
        (1, 8_000_000, Filling::EmptyUris),
        (3, 8_000_000, Filling::EmptyUris),
    ] {
        inputs.push((
            format!("(d) {count} CRLs, {filling:?}"),
            Box::new(move || stored(count, octets, filling)),
        ));
    }
    let rows: Vec<Box<dyn Fn()>> = inputs
        .into_iter()
        .flat_map(|(what, make)| {
            let make = std::rc::Rc::new(make);
            [true, false].map(|counters| {
                let (what, make) = (what.clone(), make.clone());
                Box::new(move || print_held(&what, &**make, counters)) as Box<dyn Fn()>
            })
        })
        .collect();
    let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
    crate::trust::each_in_its_own_process("tests::held_memory::held_memory_figures", &rows);
}
