//! The files of `held_memory_figures` whose signatures fail: what a
//! verification of one holds, whether the failures are set aside or the file's own
//! (LIMIT-T053). `docs/verification-budgets.md`, "What a verification whose
//! signatures fail holds", has the bound.
use super::*;
use crate::{
    domain::{ErrorCode, Policy, Stage, VerificationError},
    format::Format,
    result::{Rejection, Verification},
};

/// A file to verify whose signatures fail.
pub(super) struct Row {
    pub(super) what: String,
    pub(super) make: Box<dyn Fn() -> Input>,
    /// At least the octets of the file, as its signature parts expand, and its roots.
    octets: usize,
}

impl Row {
    /// The memory the row may take: its own bound, for at least what it verifies.
    #[cfg(feature = "path-differential")]
    pub(super) fn need(&self) -> usize {
        40 * self.octets + (64 << 20)
    }
}

/// Fails unless this process may take `need` octets and the system has them:
/// a row that did not run must not read as one that passed.
#[cfg(feature = "path-differential")]
pub(super) fn room_for(what: &str, need: usize) {
    let field = |file: &str, name: &str, at: usize| {
        let text = std::fs::read_to_string(file).unwrap();
        let line = text.lines().find(|line| line.starts_with(name)).unwrap();
        // The limit's name is of three words.
        line.split_whitespace().nth(at).unwrap().parse::<usize>()
    };
    // "unlimited" is no number.
    let limit = field("/proc/self/limits", "Max address space", 3).unwrap_or(usize::MAX);
    let available = field("/proc/meminfo", "MemAvailable:", 1).unwrap() * 1024;
    assert!(
        need <= limit.min(available),
        "{what} may need {} MB: this process may take {} MB and the system has {} MB",
        need >> 20,
        limit >> 20,
        available >> 20,
    );
}

/// What the public boundary makes of a failure of a file of `format` judged
/// under `options`: its error, the signatures it carried and the mode. A
/// failure of no type is an `internal_error` whose message is its text.
pub(super) fn rejection(
    error: anyhow::Error,
    options: &VerifyOptions<'_>,
    format: Format,
) -> Rejection {
    let error = VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
    Rejection::new(error, Policy::of(options, format == Format::Rdp))
}

/// How a verification ended: that the file verifies, or its error's code (and
/// resource); and the codes of the signatures that failed, each with how many had it.
pub(super) fn ended(result: &Result<Verification, Rejection>) -> String {
    let (mut said, outcomes) = match result {
        Ok(bundle) => ("verifies".to_owned(), &bundle.signatures[..]),
        Err(rejection) => {
            let error = rejection.error();
            let said = match error.code {
                ErrorCode::InternalError => format!("not typed: {}", error.message),
                code => {
                    let resource = error
                        .details
                        .get("resource")
                        .and_then(|value| value.as_str());
                    let resource = resource.map_or(String::new(), |name| format!(" {name}"));
                    format!("{code:?}{resource}")
                }
            };
            (said, rejection.signatures())
        }
    };
    let mut codes: Vec<(ErrorCode, usize)> = Vec::new();
    for error in outcomes.iter().filter_map(|one| one.result().err()) {
        match codes.iter_mut().find(|(code, _)| *code == error.code) {
            Some((_, times)) => *times += 1,
            None => codes.push((error.code, 1)),
        }
    }
    for (code, times) in codes {
        said.push_str(&format!(", {times} {code:?}"));
    }
    said
}

/// Makes signature `n` with these nested in it.
type Sign = std::rc::Rc<dyn Fn(usize, &[Vec<u8>]) -> Vec<u8>>;

/// A PE of `count` signatures of `sign`: beside a short one that verifies, which
/// holds them all, or the first of them holding the others.
fn pe_failing(aside: bool, count: usize, sign: &Sign) -> Vec<u8> {
    let nested = |from| (from..count).map(|n| sign(n, &[])).collect::<Vec<_>>();
    pe_of(&if aside {
        good(&nested(0))
    } else {
        sign(0, &nested(1))
    })
}

/// A short signature that verifies, with `nested` in it.
fn good(nested: &[Vec<u8>]) -> Vec<u8> {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let signer = Signs {
        der: der.clone(),
        key: 1,
    };
    authenticode(&signer, &[der], nested)
}

/// A signature by the certificate `leaf`, which it holds.
fn by(leaf: Cert, nested: &[Vec<u8>]) -> Vec<u8> {
    let der = leaf.der();
    let signer = Signs {
        der: der.clone(),
        key: 1,
    };
    authenticode(&signer, &[der], nested)
}

/// `octets` octets of purposes of three octets each, `first` before them.
fn purposes(first: &[&[u8]], octets: usize) -> Vec<u8> {
    let filling = vec![&[0x2a, 3, 4][..]; octets / 5];
    forge::eku(&[first, &filling].concat())
}

/// A signer under the root whose extKeyUsage is `usage`.
fn signer_of(usage: Vec<u8>) -> Cert {
    let mut leaf = Cert::leaf("signer", 1, "R", 3);
    leaf.extensions.as_mut().unwrap()[0] = usage;
    leaf
}

/// A signature by a short certificate that lacks codeSigning, beside ten that no
/// path goes through, each of two names of `octets` octets, whose failure names
/// none of them.
fn beside_unused(octets: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    let der = signer_of(forge::eku(&[forge::SERVER_AUTH])).der();
    let mut held = vec![der.clone()];
    held.extend((0..10).map(|n| filled(Shape::Pairs, &format!("{n}"), 2 * octets)));
    authenticode(&Signs { der, key: 1 }, &held, nested)
}

/// Signature `n`, of a signer below a CA of its own that lists `octets` of
/// purposes, of which none is codeSigning.
fn of_a_ca(octets: usize, n: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    let name = format!("CA {n}");
    let ca = Cert::ca(&name, 2, "R", 3).with(purposes(&[], octets));
    let der = Cert::leaf("signer", 1, &name, 2).der();
    let signer = Signs {
        der: der.clone(),
        key: 1,
    };
    authenticode(&signer, &[der, ca.der()], nested)
}

/// The unsigned attributes that hold `nested`.
fn holding(nested: &[Vec<u8>]) -> Vec<Vec<u8>> {
    if nested.is_empty() {
        return vec![];
    }
    vec![attr(cms::NESTED, nested.concat())]
}

/// A signature whose failure lists the 84 CAs of its signer's paths and names
/// the signer, the certificates of about `octets` octets together.
fn of_many_paths(octets: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    use bundle_report_figures::{Fill, many_chains};
    let (id, held) = many_chains(Fill::Dense, octets);
    failure_certificates::signed(&id, &held, holding(nested))
}

/// Signature `n`, of a signer of `octets` of purposes whose keyUsage does not decode.
fn undecodable(octets: usize, n: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    let mut leaf = signer_of(purposes(&[forge::CODE_SIGNING], octets));
    leaf.serial = tlv(2, &[1, n as u8]);
    // An OCTET STRING, where a BIT STRING stands.
    by(
        leaf.with(forge::extension(&forge::id_ce(15), true, &[4, 0])),
        nested,
    )
}

/// A signature that verifies but for its RFC 3161 token, whose TSA lists
/// `octets` of purposes beside timeStamping.
fn of_a_tsa(octets: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    let stamping: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 8];
    let mut tsa = signer_of(purposes(&[stamping], octets));
    // Not the signer's, which the search for the token's signer sees too.
    tsa.serial = tlv(2, &[2]);
    let tsa = tsa.der();
    let tsa = failure_certificates::Party {
        id: identity_of(&Signs {
            der: tsa.clone(),
            key: 1,
        }),
        held: vec![tsa],
    };
    let stamp = |value: &[u8]| failure_certificates::token(&tsa, value, tm(NOW).to_der().unwrap());
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let signer = identity_of(&Signs {
        der: der.clone(),
        key: 1,
    });
    failure_certificates::stamped(&signer, &[der], stamp, holding(nested))
}

/// A signature whose messageDigest is of `octets` octets.
fn of_a_digest(octets: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let id = identity_of(&Signs {
        der: der.clone(),
        key: 1,
    });
    let mut attributes = [
        attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(cms::INDIRECT)),
        attr(
            &[42, 134, 72, 134, 247, 13, 1, 9, 4],
            tlv(4, &vec![7; octets]),
        ),
    ];
    attributes.sort();
    let attributes = attributes.concat();
    let signature: Signature = id.key.sign(&tlv(0x31, &attributes));
    let tbs = &id.cert.tbs_certificate;
    let mut info = vec![
        vec![2, 1, 1],
        seq(&[
            crate::universal_string::name_der(&tbs.issuer).unwrap(),
            tbs.serial_number.to_der().unwrap(),
        ]),
        sha256_alg(),
        tlv(0xa0, &attributes),
        seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])]),
        tlv(4, signature.to_der().as_bytes()),
    ];
    if !nested.is_empty() {
        info.push(tlv(0xa1, &attr(cms::NESTED, nested.concat())));
    }
    let content = image_content(&base_pe(true), true, None);
    signed_data_parts(
        &[sha256_alg()],
        seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
        der,
        seq(&info),
    )
}

/// The name of a root that writes the most JSON of those CRL-065 has an error
/// write whole: 256 octets, of control characters.
fn crl_issuer() -> Vec<u8> {
    let attribute = seq(&[oid(&[85, 4, 3]), tlv(0x0c, &[1; 239])]);
    let name = tlv(0x30, &tlv(0x31, &attribute));
    assert_eq!(name.len(), 256);
    name
}

/// The serial number of revoked signer `n`: 20 octets, the most a CA may use.
fn revoked_serial(n: usize) -> [u8; 20] {
    let mut serial = [0x7f; 20];
    serial[19] = n as u8;
    serial
}

/// Signature `n`, of a signer that [`revoking_crl`] lists.
fn revoked(n: usize, nested: &[Vec<u8>]) -> Vec<u8> {
    let mut leaf = Cert::leaf("signer", 1, "Z", 4);
    leaf.issuer = crl_issuer();
    leaf.serial = tlv(2, &revoked_serial(n));
    by(leaf, nested)
}

/// The root of [`revoked`]'s signers.
fn revoking_root() -> Vec<u8> {
    let mut root = Cert::ca("Z", 4, "Z", 4);
    (root.subject, root.issuer) = (crl_issuer(), crl_issuer());
    root.der()
}

/// Its CRL, which lists each of `count` signers 17 times. An error writes the most
/// it may of it (CRL-065): 16 entries, with three extensions of 32 octets of the
/// four each has, and eight extensions of 256 octets of its own.
fn revoking_crl(count: usize) -> Vec<u8> {
    let extensions = |number: usize, octets: usize| -> Vec<Extension> {
        let one = |n: usize| Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new(&format!("1.2.3.{n}")).unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(vec![0; octets]).unwrap(),
        };
        (0..number).map(one).collect()
    };
    let entry = |n: usize| x509_cert::crl::RevokedCert {
        serial_number: SerialNumber::new(&revoked_serial(n)).unwrap(),
        revocation_date: tm(NOW - 60),
        crl_entry_extensions: Some(extensions(4, 32)),
    };
    crate::trust::crl_under(&crl_issuer(), 4, extensions(9, 256), |tbs| {
        let entries = (0..count).flat_map(|n| core::iter::repeat_n(entry(n), 17));
        tbs.revoked_certificates = Some(entries.collect());
    })
}

/// The store of every row but the revocations': the roots of the certificates made
/// here and of the fixtures' publisher, each with a CRL, and one without any.
fn store(file: Vec<u8>, any: bool) -> Input {
    Input {
        file,
        crls: vec![
            full_crl(&forge::name("R"), 3),
            failure_certificates::root_crl(NOW - 100, NOW + 10000, None),
        ],
        roots: vec![
            root(),
            identity().root.to_der().unwrap(),
            bundle_report_figures::bare_root(),
        ],
        any,
        ..Input::default()
    }
}

/// A package whose Publisher is not its signer's subject, which is of
/// `octets` octets in the shape found to hold the most there; `aside`, with a signature by the publisher nested in it.
fn of_another_publisher(octets: usize, aside: bool) -> Vec<u8> {
    let sign = |content: Vec<u8>| {
        let mut leaf = Cert::leaf("signer", 1, "R", 3);
        leaf.subject = long_name(Shape::Cns, "signer", octets);
        let der = leaf.der();
        let id = identity_of(&Signs {
            der: der.clone(),
            key: 1,
        });
        let good = identity();
        let held = [good.cert.to_der().unwrap()];
        let nested = failure_certificates::signed_over(good, content.clone(), &held, vec![]);
        let nested = if aside {
            vec![attr(cms::NESTED, nested)]
        } else {
            vec![]
        };
        failure_certificates::signed_over(&id, content, &[der], nested)
    };
    let parts = appx_fixtures::parts("", crypto::Hash::Sha256);
    bundle_report_figures::finish(parts, false, &sign).0
}

/// How a file ends whose `count` failures are all `code`, in both modes.
fn ends(aside: bool, count: usize, code: ErrorCode) -> Option<[String; 2]> {
    let file = if aside {
        "verifies".into()
    } else {
        format!("{code:?}")
    };
    let said = format!("{file}, {count} {code:?}");
    Some([said.clone(), said])
}

/// The rows, or, `small`, the same files with short certificates, so that how each
/// ends is known without their size.
pub(super) fn rows(small: bool) -> Vec<Row> {
    use ErrorCode::{
        AppxPublisherMismatch, CertificateChainInvalid, CertificateRevoked, ContentDigestMismatch,
        InvalidEku, RevocationUnknown,
    };
    const MB: usize = 1 << 20;
    let size = |octets: usize, short: usize| if small { short } else { octets };
    let mut rows: Vec<Row> = Vec::new();
    let mut add = |what: String, octets: usize, make: Box<dyn Fn() -> Input>| {
        rows.push(Row { what, make, octets });
    };
    let sign = |sign: fn(usize, usize, &[Vec<u8>]) -> Vec<u8>, octets: usize| -> Sign {
        std::rc::Rc::new(move |n, nested: &[Vec<u8>]| sign(octets, n, nested))
    };

    // PEs, each of `count` signatures that fail alike side by side, of about
    // `octets` octets each.
    let (long, short) = (size(ROOM, 600), size(60_000, 600));
    let (huge, ten) = (size(21 * MB, 600), size(10 * MB, 600));
    let listed = size(5_100_000, 60_000);
    // As long as a name may be, but for what stands before its RDNs.
    let name = size(MB - 100, 600);
    let seven = 7 * (long + 1000);
    for (what, count, octets, code, sign) in [
        (
            "(e) 16 failures of 7 certificates without a CRL",
            16,
            seven,
            RevocationUnknown,
            sign(
                |octets, n, nested| chain_of(octets, n, 6, Shape::Cns, nested),
                long,
            ),
        ),
        (
            "(k) a signer of 21 MB that lacks codeSigning",
            1,
            huge,
            InvalidEku,
            sign(
                |octets, _, nested| by(signer_of(purposes(&[], octets)), nested),
                huge,
            ),
        ),
        (
            "(k) a signer that lacks codeSigning beside 10 unused of two names of 1 MB",
            1,
            20 * name + 10_000,
            InvalidEku,
            sign(|octets, _, nested| beside_unused(octets, nested), name),
        ),
        (
            "(k) a failure that lists 85 certificates",
            1,
            listed + 100_000,
            RevocationUnknown,
            sign(|octets, _, nested| of_many_paths(octets, nested), listed),
        ),
        (
            "(k) 63 failures, each of a CA of 12,000 purposes",
            63,
            short,
            InvalidEku,
            sign(of_a_ca, short),
        ),
        (
            "(k) a TSA certificate of 10 MB with purposes beside timeStamping",
            1,
            ten,
            InvalidEku,
            sign(|octets, _, nested| of_a_tsa(octets, nested), ten),
        ),
        (
            "(k) 63 revocations that each name as much of a CRL as an error may",
            63,
            600,
            CertificateRevoked,
            sign(|_, n, nested| revoked(n, nested), 0),
        ),
        (
            "(k) a messageDigest of 10 MB",
            1,
            ten,
            ContentDigestMismatch,
            sign(|octets, _, nested| of_a_digest(octets, nested), ten),
        ),
        (
            "(k) 63 signers of 60 KB of purposes whose keyUsage does not decode",
            63,
            short,
            CertificateChainInvalid,
            sign(undecodable, short),
        ),
    ] {
        for aside in [false, true] {
            let sign = sign.clone();
            add(
                format!("{what}, {}", place(aside)),
                count * (octets + 4096) + MB,
                Box::new(move || {
                    let mut input = store(pe_failing(aside, count, &sign), true);
                    if code == CertificateRevoked {
                        input.roots.push(revoking_root());
                        input.crls.push(revoking_crl(count));
                    }
                    input.ends = ends(aside, count, code);
                    input
                }),
            );
        }
    }
    add(
        "(k) 8 failures of 7 certificates without a CRL, each nested in the one before".into(),
        8 * seven + MB,
        Box::new(move || {
            let sign = |nested: Vec<Vec<u8>>, n| vec![chain_of(long, n, 6, Shape::Cns, &nested)];
            Input {
                ends: ends(false, 8, RevocationUnknown),
                ..store(pe_of(&(0..8).fold(vec![], sign)[0]), true)
            }
        }),
    );

    // Packages: what the signature parts of one may expand to together
    // (APPX-014), of which a bundle's own takes a few KB.
    let part = size(4 * MB, 60_000);
    for aside in [false, true] {
        add(
            format!(
                "(k) a package's failure that lists 85 certificates of purposes, {}",
                place(aside)
            ),
            part + MB,
            Box::new(move || Input {
                ends: ends(aside, 1, RevocationUnknown),
                ..store(
                    bundle_report_figures::failing_chains(aside, None, part),
                    true,
                )
            }),
        );
        add(
            format!(
                "(k) a publisher mismatch over a subject of 1 MB, {}",
                place(aside)
            ),
            name + MB,
            Box::new(move || Input {
                file: of_another_publisher(name, aside),
                any: true,
                integrity_only: true,
                ends: ends(aside, 1, AppxPublisherMismatch),
                ..Input::default()
            }),
        );
    }
    let part = size(4 * MB - 16_000, 60_000);
    add(
        "(k) a bundle's package's failure that lists 85 certificates of purposes".into(),
        part + MB,
        Box::new(move || Input {
            ends: ends(false, 1, RevocationUnknown),
            ..store(
                bundle_report_figures::failing_chains(false, Some(1), part),
                true,
            )
        }),
    );
    add(
        "(k) an RDP signer of 10 MB without a usage RDP takes".into(),
        // In base64.
        ten / 3 * 4 + MB,
        Box::new(move || {
            let der = signer_of(purposes(&[], ten)).der();
            Input {
                ends: ends(false, 1, InvalidEku),
                ..store(rdp_of(core::slice::from_ref(&der), rdp_info(&der)), false)
            }
        }),
    );
    add(
        "(k) an MSI signer of 10 MB that lacks codeSigning".into(),
        ten + MB,
        Box::new(move || {
            let held = [signer_of(purposes(&[], ten)).der()];
            let id = identity_of(&Signs {
                der: held[0].clone(),
                key: 1,
            });
            let sign = |content: &[u8]| {
                failure_certificates::signed_over(&id, content.to_vec(), &held, vec![])
            };
            Input {
                ends: ends(false, 1, InvalidEku),
                ..store(msi_fixtures::signed_by(&sign), true)
            }
        }),
    );
    rows
}

fn place(aside: bool) -> &'static str {
    if aside { "set aside" } else { "the file's own" }
}

/// Each row's file ends as it says, under today's counters and with `reports`
/// alone, here with short certificates. What the counters of octets refuse at
/// full size is the figures' to show.
#[test]
fn the_files_whose_signatures_fail_end_as_their_rows_say() {
    for row in rows(true) {
        let input = (row.make)();
        let mut held = TrustStore::default();
        for der in &input.roots {
            held.add_roots(der).unwrap();
        }
        for crl in &input.crls {
            held.add_crl(crl).unwrap();
        }
        let options = VerifyOptions {
            signatures: if input.any {
                crate::domain::SignaturePolicy::Any
            } else {
                crate::domain::SignaturePolicy::All
            },
            ..opts(
                (!input.integrity_only).then_some(&held),
                !input.integrity_only,
            )
        };
        for (today, ends) in [true, false].into_iter().zip(input.ends.unwrap()) {
            let budget = bundle_report_figures::budget(today);
            let format = format_of(&input.file);
            let result = crate::verify::verify_inner_budget(&input.file, &options, format, &budget);
            let result = result.map_err(|error| rejection(error, &options, format));
            assert_eq!(ended(&result), ends, "{}, today {today}", row.what);
        }
    }
}
