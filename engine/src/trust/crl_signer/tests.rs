//! What a CRL signer must be (CRL-007) where no case can show it, or where a
//! case would need a fixture for one field: each test starts from one that is
//! used and changes one thing.
use crate::trust::crl_signer::CrlSigners;
use crate::trust::issuer_key::IssuerKey;
use crate::trust::loaded_crl::tests::crl_scopes_read_once::{
    crl_under, directory, full_name, point,
};
use crate::trust::loaded_crl::tests::crls_read_whole_once::{extension, searched, store};
use crate::trust::revocation::tests::{at, reason};
use crate::trust::rssig_path::tests::forge::{self, Cert, tlv};
use crate::trust::*;
use crate::x509_model::Extension;
use crate::x509_model::{CertificateList, RevokedCert, TbsCertList};
use ::der::{Decode, Encode, asn1::BitString};
use alloc::vec;

const AT: u64 = 1_800_000_000;
/// The keys of the root `R`, of its CA `X`, of the leaf `X` issued and of the
/// other certificate of `X`, which signs its CRLs.
const ROOT: u8 = 1;
const CA: u8 = 2;
const LEAF: u8 = 3;
const SIGNER: u8 = 4;

/// The SHA-256 of `der` as a report writes it.
fn sha256(der: &[u8]) -> alloc::string::String {
    crate::domain::hex(&crate::crypto::Hash::Sha256.digest(der))
}

/// An authorityKeyIdentifier that names test key `key`.
fn naming(key: u8) -> Extension {
    extension("2.5.29.35", &forge::seq(&[tlv(0x80, &[key; 4])]))
}

/// A CRL of `issuer` that key `key` signed and that names it, after `edit`.
fn crl(issuer: &str, key: u8, edit: impl FnOnce(&mut TbsCertList)) -> Vec<u8> {
    crl_under(&forge::name(issuer), key, vec![naming(key)], edit)
}

/// The entry of the leaf, revoked at `date` for reason `code`.
fn leaf_listed(date: u64, code: u8) -> Vec<RevokedCert> {
    vec![RevokedCert {
        serial_number: crate::x509_model::tests::listed(
            x509_cert::serial_number::SerialNumber::from(LEAF),
        ),
        revocation_date: at(date),
        crl_entry_extensions: Some(vec![reason(code)]),
    }]
}

fn signer() -> Cert {
    Cert::ca("X", SIGNER, "R", ROOT)
}

/// What the leaf verifies to beside the certificates `beside`, with `crls`
/// and the root's, signed at `signed_at`.
fn verified(
    beside: &[&Cert],
    crls: &[Vec<u8>],
    signed_at: Option<u64>,
) -> Result<crate::result::CertificatePath, VerificationError> {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let root = crl("R", ROOT, |_| {});
    let crls: Vec<&[u8]> = crls.iter().chain([&root]).map(Vec::as_slice).collect();
    let mut certificates = vec![decoded(&Cert::ca("X", CA, "R", ROOT))];
    certificates.extend(beside.iter().map(|cert| decoded(cert)));
    searched(
        &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls),
        &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
        &certificates,
        signed_at,
        &Budget::default(),
    )
}

/// Whether a CRL signed by the key of `signer`, the other certificate of `X`,
/// says the leaf is good.
fn used(signer: &Cert, signed_at: Option<u64>) -> bool {
    match verified(&[signer], &[crl("X", SIGNER, |_| {})], signed_at) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error.code, ErrorCode::RevocationUnknown, "{error:?}");
            false
        }
    }
}

/// The CRL is judged at the validation time, and so is the certificate that
/// signed it, whatever the time the file was signed at: one valid only then
/// signs nothing, and one issued since signs.
#[test]
fn a_crl_signer_is_judged_at_the_validation_time() {
    const SIGNED: u64 = AT - 500;
    let valid = |from: u64, to: u64| Cert {
        validity: forge::validity(from, to),
        ..signer()
    };
    for signed_at in [None, Some(SIGNED)] {
        assert!(used(&signer(), signed_at));
        assert!(!used(&valid(AT - 1000, AT - 10), signed_at));
        assert!(used(&valid(AT - 100, AT + 1000), signed_at));
    }
}

/// One above the issuer on the certificate's own path is certified by that
/// path, and so at the time the path is judged at, the signing time.
#[test]
fn a_crl_signer_on_the_path_is_judged_as_the_path_is() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let above = Cert {
        validity: forge::validity(AT - 1000, AT - 10),
        ..signer()
    };
    let crls = [crl("X", SIGNER, |_| {}), crl("R", ROOT, |_| {})];
    let used = |signed_at| {
        searched(
            &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &[&crls[0], &crls[1]]),
            &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
            &[decoded(&Cert::ca("X", CA, "X", SIGNER)), decoded(&above)],
            signed_at,
            &Budget::default(),
        )
        .is_ok()
    };
    assert!(used(Some(AT - 500)));
    assert!(!used(None));
}

/// Certificate policies are processed on the signer's path as on any other
/// (PATH-027): one that requires an explicit policy and names none is on no
/// path rssig accepts.
#[test]
fn a_crl_signer_is_judged_by_its_own_paths_policies() {
    let requires = || {
        let constraints = tlv(0x30, &[0x80, 1, 0]);
        signer().with(forge::extension(&forge::id_ce(36), true, &constraints))
    };
    assert!(!used(&requires(), None));
    let any = tlv(0x30, &tlv(0x30, &tlv(0x06, &[0x55, 0x1d, 0x20, 0])));
    let policies = forge::extension(&forge::id_ce(32), false, &any);
    assert!(used(&requires().with(policies), None));
}

/// Its own extensions are judged as an issuer's are: a repeated one, or one
/// that does not decode, is on no path.
#[test]
fn a_crl_signers_own_extensions_are_judged() {
    let identifier = || forge::subject_key_identifier(SIGNER);
    assert!(!used(&signer().with(identifier()), None));
    let unreadable = forge::extension(&forge::id_ce(31), false, &[0xff]);
    assert!(!used(&signer().with(unreadable), None));
    // As are those of each certificate above it: a cRLDistributionPoints whose
    // one point is empty (PATH-038).
    let empty_point = forge::extension(&forge::id_ce(31), false, &forge::seq(&[forge::seq(&[])]));
    let under = Cert::ca("X", SIGNER, "P", 7);
    let above = Cert::ca("P", 7, "R", ROOT);
    let crls = [
        listing("X", SIGNER, AT - 50, None),
        listing("P", 7, AT - 50, None),
    ];
    let judged = |above: &Cert| {
        let certificates = [&Cert::ca("X", CA, "R", ROOT), &under, above];
        let result = verified_among(&certificates, &crls, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(judged(&above), Ok(()));
    assert_eq!(
        judged(&above.with(empty_point)),
        Err(ErrorCode::RevocationUnknown)
    );
}

/// A CRL signer whose subjectAltName has a name that is no Unicode text is on no
/// path (PATH-013; owner, PATH-T069): its CRL neither clears a certificate nor
/// revokes one that the issuer's own CRL clears.
#[test]
fn a_crl_signer_with_a_name_that_is_no_unicode_text_signs_nothing() {
    let named = |text: &[u8]| {
        let rdn = forge::seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, text)]);
        let directory = tlv(0xa4, &forge::seq(&[tlv(0x31, &rdn)]));
        let names = forge::seq(&[directory]);
        signer().with(forge::extension(&forge::id_ce(17), false, &names))
    };
    let (text, not_utf8) = (named(b"a"), named(&[b'a', 0xff]));
    assert!(used(&text, None));
    assert!(!used(&not_utf8, None));
    let crls = [
        listing("X", CA, AT - 50, None),
        listing("X", SIGNER, AT - 40, Some(LEAF)),
    ];
    let beside = |signer: &Cert| {
        let certificates = [&Cert::ca("X", CA, "R", ROOT), signer];
        let result = verified_among(&certificates, &crls, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(beside(&text), Err(ErrorCode::CertificateRevoked));
    assert_eq!(beside(&not_utf8), Ok(()));
}

/// A CRL signer whose issuer name is empty is on no path (PATH-050; owner,
/// PATH-T084): its CRL neither clears a certificate nor revokes one that the
/// issuer's own CRL clears.
#[test]
fn a_crl_signer_without_an_issuer_name_signs_nothing() {
    let judged = |above: &[u8], crls: &[Vec<u8>]| {
        let mut signer = Cert::ca("X", SIGNER, "P", 7);
        signer.issuer = above.to_vec();
        let mut issuer = Cert::ca("P", 7, "R", ROOT);
        issuer.subject = above.to_vec();
        let of_signer = crl_under(above, 7, vec![naming(7)], |_| {});
        let crls = [crls, &[of_signer]].concat();
        let certificates = [&Cert::ca("X", CA, "R", ROOT), &signer, &issuer];
        let result = verified_among(&certificates, &crls, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let clears = [listing("X", SIGNER, AT - 40, None)];
    let revokes = [
        listing("X", CA, AT - 50, None),
        listing("X", SIGNER, AT - 40, Some(LEAF)),
    ];
    let (named, empty) = (forge::name("P"), forge::seq(&[]));
    assert_eq!(judged(&named, &clears), Ok(()));
    assert_eq!(judged(&empty, &clears), Err(ErrorCode::RevocationUnknown));
    assert_eq!(judged(&named, &revokes), Err(ErrorCode::CertificateRevoked));
    assert_eq!(judged(&empty, &revokes), Ok(()));
}

/// A CRL whose authorityKeyIdentifier has a name that is no Unicode text, which
/// fails a certificate's path, is used as any other (CRL-044, PATH-T069): alone
/// it clears the certificate, and its listing revokes it.
#[test]
fn a_crl_whose_key_identifier_has_a_name_that_is_no_unicode_text_is_used() {
    let rdn = forge::seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, &[b'a', 0xff])]);
    let directory = tlv(0xa4, &forge::seq(&[tlv(0x31, &rdn)]));
    let fields = [tlv(0x80, &[CA; 4]), tlv(0xa1, &directory), tlv(0x82, &[1])];
    let said = |listed: Option<Vec<RevokedCert>>| {
        let named = extension("2.5.29.35", &forge::seq(&fields));
        let crl = crl_under(&forge::name("X"), CA, vec![named], |tbs| {
            tbs.revoked_certificates = listed;
        });
        let result = verified(&[], &[crl], None);
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(said(None), Ok(()));
    let revoked = Err(ErrorCode::CertificateRevoked);
    assert_eq!(said(Some(leaf_listed(AT - 70, 1))), revoked);
}

/// CRL-013, CRL-010 (PATH-T069): a partition whose scope has a name that is no
/// Unicode text, or whose certificate's issuerAltName has, is no usable CRL. So
/// it no longer keeps a file from verifying where it lists nothing and only its
/// being usable did: beside a removeFromCRL listing (CRL-016), for more than 16
/// relative points (CRL-010), as the newest CRL of a rollover (CRL-008), and as
/// the issuer's own beside another key's listing and newer clean CRL (CRL-007).
#[test]
fn a_partition_of_a_name_that_is_no_unicode_text_keeps_no_file_from_verifying() {
    const REVOKED: ErrorCode = ErrorCode::CertificateRevoked;
    let ext = |id: u8, value: &[u8]| forge::extension(&forge::id_ce(id), false, value);
    let uri = tlv(0x86, b"http://b/");
    let attribute = |text: &[u8]| forge::seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, text)]);
    let run = |leaf: &Cert, issuers: &[Cert], crls: &[Vec<u8>]| {
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let root = listing("R", ROOT, AT - 60, None);
        let crls: Vec<&[u8]> = crls.iter().chain([&root]).map(Vec::as_slice).collect();
        let result = searched(
            &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls),
            &decoded(leaf),
            &issuers.iter().map(decoded).collect::<Vec<_>>(),
            None,
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    let partition = |names: &[Vec<u8>], named: bool, this_update: u64| {
        let mut extensions = vec![point(&forge::seq(&[full_name(names)]))];
        extensions.extend(named.then(|| naming(CA)));
        crl_under(&forge::name("X"), CA, extensions, |tbs| {
            tbs.this_update = at(this_update);
        })
    };
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let rollover = [Cert::ca("X", CA, "X", SIGNER), signer()];
    let leaf = || Cert::leaf("signer", LEAF, "X", CA);
    for (text, verifies) in [(&b"a"[..], false), (&[b'a', 0xff], true)] {
        let name = tlv(0xa4, &forge::seq(&[tlv(0x31, &attribute(text))]));
        let both = [uri.clone(), name];
        let listed = ext(31, &forge::seq(&[forge::seq(&[full_name(&both[..1])])]));
        // The name in the partition's scope, and in the issuerAltName.
        for (leaf, scope) in [
            (leaf().with(listed), &both[..]),
            (leaf().with(ext(18, &forge::seq(&both))), &both[..1]),
        ] {
            let expected = |code| if verifies { Ok(()) } else { Err(code) };
            let released = [
                partition(scope, true, AT - 50),
                releasing("X", CA, AT - 40, LEAF),
            ];
            let said = run(&leaf, std::slice::from_ref(&issuer), &released);
            assert_eq!(said, expected(REVOKED), "removeFromCRL");
            let newest = [
                partition(scope, false, AT - 5),
                listing("X", CA, AT - 50, None),
                listing("X", SIGNER, AT - 50, None),
            ];
            let ambiguous = ErrorCode::CertificateChainInvalid;
            assert_eq!(run(&leaf, &rollover, &newest), expected(ambiguous));
            let another_key = [
                partition(scope, true, AT - 50),
                listing("X", SIGNER, AT - 40, Some(LEAF)),
                listing("X", SIGNER, AT - 30, None),
            ];
            let issuers = [issuer.clone(), signer()];
            let said = run(&leaf, &issuers, &another_key);
            assert_eq!(said, expected(REVOKED), "another key");
        }
        let relative = |n: usize| {
            let name = tlv(0xa1, &attribute(format!("{n}").as_bytes()));
            forge::seq(&[tlv(0xa0, &name)])
        };
        let points: Vec<_> = (0..17).map(relative).collect();
        let many = leaf().with(ext(31, &forge::seq(&points)));
        let crls = [
            partition(&both, true, AT - 50),
            listing("X", CA, AT - 5, None),
        ];
        let said = run(&many, std::slice::from_ref(&issuer), &crls);
        let expected = if verifies {
            Ok(())
        } else {
            Err(ErrorCode::InvalidCrl)
        };
        assert_eq!(said, expected, "17 relative points");
    }
}

/// CRL-010, PATH-034: a point relative to the CRL's issuer whose value has the
/// octet that stands for a UniversalString matches by its octets, so the
/// partition that names it revokes beside an older clean CRL.
#[test]
fn a_relative_point_matched_by_its_octets_revokes() {
    for tag in [0x0c, 0xdc] {
        let attribute = forge::seq(&[tlv(6, &[0x55, 4, 3]), tlv(tag, b"a")]);
        let relative = tlv(0xa0, &tlv(0xa1, &attribute));
        let points = forge::seq(&[forge::seq(std::slice::from_ref(&relative))]);
        let leaf = Cert::leaf("signer", LEAF, "X", CA).with(forge::extension(
            &forge::id_ce(31),
            false,
            &points,
        ));
        let scope = point(&forge::seq(&[relative]));
        let partition = crl_under(&forge::name("X"), CA, vec![scope, naming(CA)], |tbs| {
            tbs.this_update = at(AT - 20);
            tbs.revoked_certificates = Some(leaf_listed(AT - 70, 1));
        });
        let (clean, root) = (
            listing("X", CA, AT - 30, None),
            listing("R", ROOT, AT - 60, None),
        );
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let result = searched(
            &store(
                &Cert::ca("R", ROOT, "R", ROOT).der(),
                &[&partition, &clean, &root],
            ),
            &decoded(&leaf),
            &[decoded(&Cert::ca("X", CA, "R", ROOT))],
            None,
            &Budget::default(),
        );
        let said = result.map(|_| ()).map_err(|error| error.code);
        assert_eq!(said, Err(ErrorCode::CertificateRevoked), "{tag:#x}");
    }
}

/// PATH-013, CRL-013, CRL-010 (PATH-T069): a CRL left unused for a name that is
/// no Unicode text, in its scope, its signer's certificate or the issuerAltName
/// it is matched by, neither counts nor blocks, whoever signed it and the clean
/// CRL, also for a CRL signer's own status and an intermediate's: each file
/// here verifies, and is refused where the name is text. The most it costs is a
/// revocation of the leaf itself.
#[test]
fn a_crl_left_unused_for_a_name_neither_counts_nor_blocks() {
    const REVOKED: ErrorCode = ErrorCode::CertificateRevoked;
    const CHAIN: ErrorCode = ErrorCode::CertificateChainInvalid;
    const THIRD: u8 = 9;
    let ext = |id: u8, value: &[u8]| forge::extension(&forge::id_ce(id), false, value);
    let attribute = |text: &[u8]| forge::seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, text)]);
    let points = |uri: &Vec<u8>| {
        let name = full_name(std::slice::from_ref(uri));
        ext(31, &forge::seq(&[forge::seq(&[name])]))
    };
    let partition = |issuer: &str, key: u8, names: &[Vec<u8>], when: u64, listed: bool| {
        let scope = point(&forge::seq(&[full_name(names)]));
        crl_under(&forge::name(issuer), key, vec![scope, naming(key)], |tbs| {
            tbs.this_update = at(when);
            tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 70, 1));
        })
    };
    let (a, b) = (tlv(0x86, b"http://a/"), tlv(0x86, b"http://b/"));
    let own = || Cert::ca("X", CA, "R", ROOT);
    let third = || Cert::ca("X", THIRD, "R", ROOT);
    let leaf = || Cert::leaf("signer", LEAF, "X", CA);
    let of_root = |when| listing("R", ROOT, when, None);
    let root = |extension: Option<Vec<u8>>| {
        let root = Cert::ca("R", ROOT, "R", ROOT);
        extension.map_or(root.clone(), |extension| root.with(extension))
    };
    let relative = |n: usize| {
        let name = tlv(0xa1, &attribute(format!("{n}").as_bytes()));
        forge::seq(&[tlv(0xa0, &name)])
    };
    let many: Vec<_> = (0..17).map(relative).collect();
    for (text, verifies) in [(&b"a"[..], false), (&[b'a', 0xff], true)] {
        let name = tlv(0xa4, &forge::seq(&[tlv(0x31, &attribute(text))]));
        let both = [b.clone(), name.clone()];
        let only_b = std::slice::from_ref(&b);
        let named = || signer().with(ext(17, &forge::seq(std::slice::from_ref(&name))));
        // What fails, the roots, the leaf, the other certificates, the CRLs
        // and the failure where the name is text.
        type Row<'a> = (&'a str, Vec<Cert>, Cert, Vec<Cert>, Vec<Vec<u8>>, ErrorCode);
        let rows: [Row<'_>; 7] = [
            (
                "a CRL signer's clean CRL beside a removeFromCRL listing",
                vec![root(None)],
                leaf(),
                vec![own(), named()],
                vec![
                    listing("X", SIGNER, AT - 50, None),
                    releasing("X", CA, AT - 40, LEAF),
                    of_root(AT - 60),
                ],
                REVOKED,
            ),
            (
                "a CRL signer's partition for 17 relative points",
                vec![root(None)],
                leaf().with(ext(31, &forge::seq(&many))),
                vec![own(), named(), third()],
                vec![
                    partition("X", SIGNER, only_b, AT - 5, false),
                    listing("X", THIRD, AT - 50, None),
                    of_root(AT - 60),
                ],
                ErrorCode::InvalidCrl,
            ),
            (
                "a CRL signer's listing beside a third key's clean CRL",
                vec![root(None)],
                leaf(),
                vec![own(), named(), third()],
                vec![
                    listing("X", SIGNER, AT - 20, Some(LEAF)),
                    listing("X", THIRD, AT - 30, None),
                    of_root(AT - 60),
                ],
                REVOKED,
            ),
            (
                "another key's partition beside that key's clean CRL",
                vec![root(None)],
                leaf().with(points(&b)),
                vec![own(), signer()],
                vec![
                    partition("X", SIGNER, &both, AT - 20, true),
                    listing("X", SIGNER, AT - 30, None),
                    of_root(AT - 60),
                ],
                REVOKED,
            ),
            (
                "the scope that clears the signer of the revoking CRL",
                vec![root(None)],
                leaf(),
                vec![own().with(points(&a)), signer().with(points(&b))],
                vec![
                    listing("X", CA, AT - 50, None),
                    listing("X", SIGNER, AT - 40, Some(LEAF)),
                    partition("R", ROOT, std::slice::from_ref(&a), AT - 60, false),
                    partition("R", ROOT, &both, AT - 60, false),
                ],
                REVOKED,
            ),
            (
                "the issuerAltName that clears the signer of the revoking CRL",
                vec![root(None)],
                leaf(),
                vec![
                    own().with(points(&a)),
                    signer().with(ext(18, &forge::seq(&both))),
                ],
                vec![
                    listing("X", CA, AT - 50, None),
                    listing("X", SIGNER, AT - 40, Some(LEAF)),
                    partition("R", ROOT, std::slice::from_ref(&a), AT - 60, false),
                    partition("R", ROOT, only_b, AT - 60, false),
                ],
                REVOKED,
            ),
            (
                "the scope that clears an intermediate under a damaged root",
                vec![
                    root(Some(ext(35, &[5, 0]))),
                    Cert::ca("Q", THIRD, "Q", THIRD),
                ],
                leaf(),
                vec![
                    own().with(points(&b)),
                    numbered(Cert::ca("X", CA, "Q", THIRD), 77),
                ],
                vec![
                    listing("X", CA, AT - 50, None),
                    partition("R", ROOT, &both, AT - 60, false),
                    listing("Q", THIRD, AT - 60, None),
                ],
                CHAIN,
            ),
        ];
        for (what, roots, leaf, held, crls, code) in rows {
            let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
            let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
            let mut store = store(&roots[0].der(), &crls);
            for root in &roots[1..] {
                store.add_roots(&root.der()).unwrap();
            }
            let held: Vec<_> = held.iter().map(decoded).collect();
            let result = searched(&store, &decoded(&leaf), &held, None, &Budget::default());
            let said = result.map(|_| ()).map_err(|error| error.code);
            let expected = if verifies { Ok(()) } else { Err(code) };
            assert_eq!(said, expected, "{what}");
        }
    }
}

/// A CRL signer may be a CA or not and may carry nameConstraints, as a file's
/// signer may, and may list purposes none of which is the file's.
#[test]
fn a_crl_signer_need_not_be_what_a_files_signer_is() {
    let extensions = signer().extensions.unwrap();
    let not_a_ca = Cert {
        extensions: Some(extensions[1..].to_vec()),
        ..signer()
    };
    assert!(used(&not_a_ca, None));
    assert!(used(
        &signer().with(forge::eku(&[forge::SERVER_AUTH])),
        None
    ));
    let constraints = forge::name_constraints(Some(&[forge::dns("a")]), None);
    assert!(used(&signer().with(constraints), None));
}

/// A CRL names its signer by key identifier, which another CA's certificate
/// may have too: only one of the CRL issuer's name signs for it, as CRL-041
/// compares names.
#[test]
fn a_crl_signer_has_the_issuers_name() {
    let named = |subject: &str| Cert {
        subject: forge::name(subject),
        ..signer()
    };
    assert!(used(&named("x"), None));
    assert!(!used(&named("Y"), None));
}

/// Its key may be of another kind than the issuer's: a P-384 key's CRL for a
/// P-256 key's certificate. The cross-check runs webpki on it too, which
/// calls such a CRL's algorithm unsupported for the issuer's key.
#[test]
fn a_crl_signer_may_have_another_kind_of_key_than_the_issuer() {
    use p384::ecdsa::{Signature, SigningKey, signature::Signer};
    let key = SigningKey::from_bytes((&[SIGNER; 48]).into()).unwrap();
    let mut certificate = signer();
    certificate.spki = crate::x509_model::SubjectPublicKeyInfo::from_key(*key.verifying_key())
        .unwrap()
        .to_der()
        .unwrap();
    let signed = crl("X", SIGNER, |_| {});
    let mut signed = CertificateList::from_der(&signed).unwrap();
    let sha384 = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    signed.tbs_cert_list.signature.oid = sha384.into();
    signed.signature_algorithm.oid = sha384.into();
    let signature: Signature = key.sign(&signed.tbs_cert_list.to_der().unwrap());
    signed.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let signed = signed.to_der().unwrap();
    verified(&[&certificate], core::slice::from_ref(&signed), None).unwrap();
    // Another P-384 key did not sign it.
    let other = SigningKey::from_bytes((&[SIGNER + 1; 48]).into()).unwrap();
    certificate.spki = crate::x509_model::SubjectPublicKeyInfo::from_key(*other.verifying_key())
        .unwrap()
        .to_der()
        .unwrap();
    let error = verified(&[&certificate], &[signed], None).unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
}

/// TIME-015 reads the listing of a timestamped signer alike whichever key
/// signed the CRL, and a listing under either that states a compromise keeps
/// every other counting, whatever its age.
#[test]
fn a_listing_after_the_signing_time_is_discounted_whichever_key_signed_it() {
    const SIGNED: Option<u64> = Some(AT - 500);
    let listing = |key: u8, this_update: u64, date: u64, code: u8| {
        crl("X", key, |tbs| {
            tbs.this_update = at(this_update);
            tbs.revoked_certificates = Some(leaf_listed(date, code));
        })
    };
    let signer = signer();
    let verified = |crls: &[Vec<u8>], signed_at| verified(&[&signer], crls, signed_at);
    let superseded = || listing(SIGNER, AT - 50, AT - 100, 4);
    let report = verified(&[superseded()], SIGNED).unwrap();
    assert_eq!(report.revoked_after_signing.len(), 1);
    // Beside the issuer's own CRL that decides, one older than it is read once
    // every newer listing is known, whatever the order.
    let clean = || crl("X", CA, |tbs| tbs.this_update = at(AT - 60));
    let older = |code: u8| listing(SIGNER, AT - 80, AT - 100, code);
    assert!(verified(&[clean(), older(4), superseded()], SIGNED).is_ok());
    let compromised = || older(1);
    for (crls, signed_at) in [
        (vec![clean(), superseded(), compromised()], SIGNED),
        (vec![clean(), compromised(), superseded()], SIGNED),
        (vec![superseded()], None),
        (vec![listing(SIGNER, AT - 50, AT - 100, 1)], SIGNED),
        (
            vec![superseded(), listing(CA, AT - 80, AT - 100, 1)],
            SIGNED,
        ),
        (vec![superseded(), compromised()], SIGNED),
    ] {
        let error = verified(&crls, signed_at).unwrap_err();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
    }
}

/// LIMIT-011: a certificate tried under two configured roots counts twice.
/// None of these signed the CRL, so every path tries each.
#[test]
fn a_crl_signer_tried_under_two_roots_counts_twice() {
    let run = |count: u8| {
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let mut certificates = vec![
            decoded(&Cert::ca("X", CA, "R", ROOT)),
            decoded(&Cert::ca("X", CA, "S", 9)),
        ];
        for n in 0..count {
            let mut other = Cert::ca("X", 20 + n, "R", ROOT);
            other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(SIGNER);
            certificates.push(decoded(&other));
        }
        let crls = [
            crl("X", SIGNER, |_| {}),
            crl("R", ROOT, |_| {}),
            crl("S", 9, |_| {}),
        ];
        let mut store = store(
            &Cert::ca("R", ROOT, "R", ROOT).der(),
            &crls.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        );
        store.add_roots(&Cert::ca("S", 9, "S", 9).der()).unwrap();
        let leaf = decoded(&Cert::leaf("signer", LEAF, "X", CA));
        searched(&store, &leaf, &certificates, None, &Budget::default()).unwrap_err()
    };
    assert_eq!(run(4).code, ErrorCode::RevocationUnknown);
    let error = run(5);
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.details()["resource"], "crl_signers");
    assert_eq!(error.details()["limit"], 8);
}

/// A key above the issuer on the certificate's own path signs for it only as
/// the certificate of the issuer's name that may sign CRLs, and never where it
/// is the certificate's own key, under another name.
#[test]
fn a_key_higher_on_the_path_signs_only_as_the_issuer() {
    // leaf <- X (key 2) <- `above` (key 4) <- R, with a CRL of X by key 4.
    let judged = |above: Cert, above_name: &str, leaf_key: u8| {
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        // The status of X, where another CA issued it.
        let status = crl(above_name, SIGNER, |tbs| tbs.this_update = at(AT - 60));
        let crls = [crl("X", SIGNER, |_| {}), crl("R", ROOT, |_| {}), status];
        let result = searched(
            &store(
                &Cert::ca("R", ROOT, "R", ROOT).der(),
                &crls.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            ),
            &decoded(&Cert::leaf("signer", leaf_key, "X", CA)),
            &[
                decoded(&Cert::ca("X", CA, above_name, SIGNER)),
                decoded(&above),
            ],
            None,
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    let unknown = Err(ErrorCode::RevocationUnknown);
    assert_eq!(judged(signer(), "X", LEAF), Ok(()));
    assert_eq!(judged(signer(), "X", SIGNER), unknown);
    let other = Cert::ca("Y", SIGNER, "R", ROOT);
    assert_eq!(judged(other, "Y", LEAF), unknown);
}

/// A key above the issuer that may not sign CRLs signs none for it either: here
/// the status of the certificate below it is another signer's to give, in a
/// partition for CA certificates, and only its own is for the leaf.
#[test]
fn a_key_higher_on_the_path_needs_crl_sign() {
    let judged = |bits: u8| {
        let usage = forge::extension(&forge::id_ce(15), true, &[3, 2, 1, bits]);
        let certificates = [
            Cert::ca("X", CA, "X", SIGNER),
            signer().with(usage),
            Cert::ca("X", 9, "R", ROOT),
        ]
        .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap());
        let role = |key: u8, only: u8| {
            let scope = [full_name(&[directory("X")]), tlv(only, &[0xff])];
            let role = point(&forge::seq(&scope));
            crl_under(&forge::name("X"), key, vec![naming(key), role], |_| {})
        };
        let crls = [role(SIGNER, 0x81), role(9, 0x82), crl("R", ROOT, |_| {})];
        let leaf = Cert::leaf("signer", LEAF, "X", CA).der();
        let result = searched(
            &store(
                &Cert::ca("R", ROOT, "R", ROOT).der(),
                &crls.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            ),
            &DecodedCertificate::decode(&leaf).unwrap(),
            &certificates,
            None,
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    // keyCertSign and cRLSign, then keyCertSign alone.
    assert_eq!(judged(0b110), Ok(()));
    assert_ne!(judged(0b100), Ok(()));
}

/// CRL-008 holds on the signer's own path: two issuers of one name there whose
/// CRLs name no key leave its status unknown, and so it signs nothing.
#[test]
fn a_crl_signer_whose_path_has_ambiguous_issuer_keys_signs_nothing() {
    let used = |named: bool| {
        let certificates = [
            Cert::ca("X", SIGNER, "P", 7),
            Cert::ca("P", 7, "P", 8),
            Cert::ca("P", 8, "R", ROOT),
        ];
        let of = |key: u8, before: u64| {
            let extensions = if named { vec![naming(key)] } else { vec![] };
            crl_under(&forge::name("P"), key, extensions, |tbs| {
                tbs.this_update = at(AT - before);
            })
        };
        let crls = [crl("X", SIGNER, |_| {}), of(7, 50), of(8, 60)];
        verified(&certificates.each_ref(), &crls, None).is_ok()
    };
    assert!(used(true));
    assert!(!used(false));
}

/// What the leaf of `X` verifies to where the file embeds `certificates` and
/// nothing else, with `crls` and an older one of the root.
fn verified_among(
    certificates: &[&Cert],
    crls: &[Vec<u8>],
    budget: &Budget,
) -> Result<crate::result::CertificatePath, VerificationError> {
    signed_among(certificates, crls, None, budget)
}

/// [`verified_among`] for a leaf that signed at `signed_at`.
fn signed_among(
    certificates: &[&Cert],
    crls: &[Vec<u8>],
    signed_at: Option<u64>,
    budget: &Budget,
) -> Result<crate::result::CertificatePath, VerificationError> {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let root = listing("R", ROOT, AT - 60, None);
    let crls: Vec<&[u8]> = crls.iter().chain([&root]).map(Vec::as_slice).collect();
    let certificates: Vec<_> = certificates.iter().map(|cert| decoded(cert)).collect();
    searched(
        &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls),
        &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
        &certificates,
        signed_at,
        budget,
    )
}

/// A CRL of `issuer` that key `key` signed at `this_update` and that names it,
/// listing certificate `listed`.
fn listing(issuer: &str, key: u8, this_update: u64, listed: Option<u8>) -> Vec<u8> {
    crl(issuer, key, |tbs| {
        tbs.this_update = at(this_update);
        tbs.revoked_certificates = listed.map(|serial| {
            vec![RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    x509_cert::serial_number::SerialNumber::from(serial),
                ),
                revocation_date: at(this_update - 10),
                crl_entry_extensions: None,
            }]
        });
    })
}

/// `cert` with serial number `serial`, so that two certificates of one key
/// are two.
fn numbered(cert: Cert, serial: u8) -> Cert {
    Cert {
        serial: tlv(0x02, &[serial]),
        ..cert
    }
}

/// A key above the CRL signer on the certificate's own path is the
/// certificate's: the signer does not count, as an embedded one on such a path
/// does not (CRL-007).
#[test]
fn a_crl_signer_under_the_certificates_own_key_signs_nothing() {
    for (above, used) in [(9, true), (LEAF, false)] {
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("Y", above, AT - 50, None),
        ];
        let signer = Cert::ca("X", SIGNER, "Y", above);
        let above = numbered(Cert::ca("Y", above, "R", ROOT), 90);
        for issuer in [Cert::ca("X", CA, "X", SIGNER), Cert::ca("X", CA, "R", ROOT)] {
            let result = verified_among(&[&issuer, &signer, &above], &crls, &Budget::default());
            assert_eq!(result.is_ok(), used);
            if let Err(error) = result {
                assert_eq!(error.code, ErrorCode::RevocationUnknown, "{error:?}");
            }
        }
    }
}

/// A certificate whose key is the configured root's has every signer under its
/// own key.
#[test]
fn no_crl_signer_speaks_of_a_certificate_with_the_roots_key() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    for (key, used) in [(LEAF, true), (ROOT, false)] {
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("R", ROOT, AT - 50, None),
        ];
        let result = searched(
            &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &[&crls[0], &crls[1]]),
            &decoded(&Cert::leaf("signer", key, "X", CA)),
            &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(&signer())],
            None,
            &Budget::default(),
        );
        assert_eq!(result.is_ok(), used);
    }
}

/// Where the signer's first path goes through the certificate's own key, one
/// that does not is looked for, whichever the file holds first: here the CRL
/// lists the leaf's issuer, whose key another CA `Y` has too. The second search
/// is a second try. Where the path goes through that very certificate, which
/// the signer lists, it is no path for the signer, and one search finds the
/// other.
#[test]
fn a_crl_signers_path_apart_from_the_certificates_key_is_found_in_any_order() {
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let twin = numbered(Cert::ca("Y", CA, "R", ROOT), 80);
    let signer = Cert::ca("R", SIGNER, "P", 7);
    let apart = Cert::ca("P", 7, "R", ROOT);
    let crls = [
        listing("X", CA, AT - 50, None),
        listing("Y", CA, AT - 50, None),
        listing("P", 7, AT - 50, None),
        listing("R", SIGNER, AT - 10, Some(CA)),
    ];
    for (over, first_through) in [("Y", 3), ("X", 2)] {
        let through = numbered(Cert::ca("P", 7, over, CA), 70);
        for (held, searches) in [([&through, &apart], first_through), ([&apart, &through], 2)] {
            let budget = Budget::default();
            let held = [&issuer, &twin, held[0], held[1], &signer];
            let result = verified_among(&held, &crls, &budget);
            assert_eq!(result.err().unwrap().code, ErrorCode::CertificateRevoked);
            assert_eq!(budget.tally.searches.get(), searches);
        }
        // With no other path, the signer says nothing of that certificate.
        let held = [&issuer, &twin, &through, &signer];
        assert!(verified_among(&held, &crls, &Budget::default()).is_ok());
    }
}

/// A CRL signer whose search ends at a limit of its own may have signed a CRL
/// that lists the certificate: the verification fails as a signer's own search
/// that ends there does, whatever the issuer's own CRL says.
#[test]
fn a_crl_signers_search_that_reaches_a_limit_fails_the_verification() {
    let verified = |decoys: u8, listed| {
        let issuer = Cert::ca("X", CA, "R", ROOT);
        let signer = Cert::ca("X", SIGNER, "P", 7);
        let decoys: Vec<Cert> = (0..decoys)
            .map(|number| {
                let mut decoy = Cert::ca("P", 100 + number, "R", ROOT);
                decoy.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(7);
                decoy
            })
            .collect();
        let last = Cert::ca("P", 7, "R", ROOT);
        let mut certificates = vec![&issuer];
        certificates.extend(&decoys);
        certificates.extend([&signer, &last]);
        let crls = [
            listing("X", CA, AT - 50, None),
            listing("X", SIGNER, AT - 10, listed),
            listing("P", 7, AT - 50, None),
        ];
        verified_among(&certificates, &crls, &Budget::default())
    };
    assert_eq!(
        verified(0, Some(LEAF)).err().unwrap().code,
        ErrorCode::CertificateRevoked
    );
    let error = verified(110, Some(LEAF)).err().unwrap();
    assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(error.details()["failure"], "signature_check_limit");
    // What every failed path search carries (`path_error`).
    assert_eq!(error.details()["certificate"]["subject"], "CN=signer");
    // One that lists nothing is not looked for beside the issuer's own.
    assert!(verified(110, None).is_ok());
}

/// So does one that ends at the depth limit beside a certificate on no path
/// that does not read, whose failure would rank above that limit (PATH-044).
#[test]
fn an_unread_certificate_on_no_path_does_not_hide_a_crl_signers_depth_limit() {
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let signer = Cert::ca("X", SIGNER, "P0", 10);
    let above: Vec<Cert> = (0..9u8)
        .map(|n| match n {
            8 => Cert::ca("P8", 18, "R", ROOT),
            _ => Cert::ca(&format!("P{n}"), 10 + n, &format!("P{}", n + 1), 11 + n),
        })
        .collect();
    let unread =
        Cert::ca("Q", 90, "R", ROOT).with(forge::extension(&[0x2a, 3, 1, 1], true, &[0x05, 0x00]));
    let verified = |unread: Option<&Cert>, listed| {
        let mut certificates = vec![&issuer, &signer];
        certificates.extend(&above);
        certificates.extend(unread);
        let crls = [
            listing("X", CA, AT - 50, None),
            listing("X", SIGNER, AT - 10, listed),
        ];
        verified_among(&certificates, &crls, &Budget::default())
    };
    for beside in [None, Some(&unread)] {
        let error = verified(beside, Some(LEAF)).err().unwrap();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
        assert_eq!(error.details()["failure"], "path_depth_limit");
        // One that lists nothing is not looked for beside the issuer's own.
        assert!(verified(beside, None).is_ok());
    }
}

/// So does one that met the depth limit beside a path that failed for a reason
/// that ranks above it (PATH-025), whichever the file holds first: the path not
/// followed may certify the signer. The verification made last fails for it;
/// the first is as it was, and asks for that one (`verify::judged_last`).
#[test]
fn no_other_failure_hides_a_crl_signers_depth_limit() {
    let issuer = Cert::ca("X", CA, "R", ROOT);
    // `P0` to `P<last>`, each issued by the next and the last by the root.
    let above = |last: u8| -> Vec<Cert> {
        let under = |n: u8| match n == last {
            true => Cert::ca(&format!("P{n}"), 10 + n, "R", ROOT),
            false => Cert::ca(&format!("P{n}"), 10 + n, &format!("P{}", n + 1), 11 + n),
        };
        (0..=last).map(under).collect()
    };
    let (deep, short) = (above(6), above(5));
    // Another certificate of the signer's issuer, under the root itself.
    let beside = |serial| numbered(Cert::ca("P0", 10, "R", ROOT), serial);
    let critical = forge::extension(&[0x2a, 3, 1, 1], true, &[0x05, 0x00]);
    let explicit = forge::extension(&forge::id_ce(36), false, &tlv(0x30, &tlv(0x80, &[0])));
    let expired = Cert {
        validity: forge::validity(AT - 200, AT - 100),
        ..beside(61)
    };
    // The error's code and `details.failure`, where `R` revoked certificate 60.
    let verified = |above: &[Cert], beside: &[Cert], first: bool| {
        let signer = Cert::ca("X", SIGNER, "P0", 10);
        let groups = if first {
            [beside, above]
        } else {
            [above, beside]
        };
        let mut certificates = vec![&issuer, &signer];
        certificates.extend(groups.into_iter().flatten());
        let mut crls = vec![
            listing("X", CA, AT - 50, None),
            listing("X", SIGNER, AT - 10, Some(LEAF)),
            listing("R", ROOT, AT - 20, Some(60)),
        ];
        crls.extend((0..=6).map(|n| listing(&format!("P{n}"), 10 + n, AT - 50, None)));
        let (early, last) = (Budget::default(), Budget::default());
        last.trust.judge_last();
        let accepted = verified_among(&certificates, &crls, &early).is_ok();
        let error = verified_among(&certificates, &crls, &last).err()?;
        assert_eq!(accepted, early.trust.reads_otherwise());
        let failure = error.details().get("failure").cloned();
        Some((error.code, failure.unwrap_or_default()))
    };
    let depth = Some((
        ErrorCode::CertificateChainInvalid,
        serde_json::json!("path_depth_limit"),
    ));
    let rows = [
        ("critical extension", vec![beside(61).with(critical)]),
        ("expired", vec![expired]),
        ("revoked", vec![beside(60)]),
        ("no valid policy", vec![beside(61).with(explicit)]),
    ];
    for (name, beside) in &rows {
        for first in [true, false] {
            let judged = |above| verified(above, beside, first);
            assert_eq!(judged(&deep), depth, "{name}, first: {first}");
        }
        // The other failure alone is no limit of the depth.
        assert_ne!(verified(&[], beside, true), depth, "{name}");
    }
    // With six issuers, the most a path holds, only a copy of the root would be
    // a seventh: the revoked path is all there is, and the issuer's own CRL
    // clears the leaf. With another key of the root's name one more is not.
    let mut revoked = short.clone();
    revoked[5] = numbered(revoked[5].clone(), 60);
    let copy = Cert::ca("R", ROOT, "R", ROOT);
    let another = Cert::ca("R", 70, "R", ROOT);
    for first in [true, false] {
        let judged = |beside: &[Cert]| verified(&revoked, beside, first);
        assert_eq!(judged(&[]), None);
        assert_eq!(judged(core::slice::from_ref(&copy)), None);
        assert_eq!(judged(core::slice::from_ref(&another)), depth);
        assert_eq!(judged(&[copy.clone(), another.clone()]), depth);
        // Of the root's name and key, but issued by another.
        assert_eq!(judged(&[Cert::ca("R", ROOT, "Q", 71)]), depth);
        // Self-issued, with a key that is not the root's.
        assert_eq!(judged(&[Cert::ca("R", 70, "R", 70)]), depth);
    }
    // A limit that ends the search is reported as itself: here the signature
    // checks, spent on certificates whose keys did not sign the signer.
    let decoys: Vec<Cert> = (100..160)
        .map(|key| Cert::ca("P0", key, "R", ROOT))
        .collect();
    let (_, failure) = verified(&deep, &decoys, false).unwrap();
    assert_eq!(failure, "signature_check_limit");
    // A path that certifies the signer is enough, whatever was not followed:
    // what its CRL lists counts.
    for (above, beside) in [(&deep, vec![beside(61)]), (&short, vec![beside(60)])] {
        for first in [true, false] {
            let (code, _) = verified(above, &beside, first).unwrap();
            assert_eq!(code, ErrorCode::CertificateRevoked);
        }
    }
}

/// What the paths that were followed say of such a signer still counts: here
/// that it has no status, so that what it lists keeps another key from clearing
/// the leaf's certificate, and the search under a second root meets the limit
/// of eight signers, which `--signatures any` does not set aside (POLICY-001).
#[test]
fn a_crl_signers_depth_limit_leaves_the_files_search_as_it_was() {
    let error = |deep: bool| {
        let mut held = vec![
            Cert::ca("X", CA, "R", ROOT),
            Cert::ca("X", CA, "S", 9),
            Cert::ca("X", SIGNER, "R", ROOT),
            Cert::ca("X", 5, "P0", 10),
            numbered(Cert::ca("P0", 10, "R", ROOT), 60),
        ];
        let under = |n: u8| match n {
            6 => Cert::ca("P6", 16, "R", ROOT),
            _ => Cert::ca(&format!("P{n}"), 10 + n, &format!("P{}", n + 1), 11 + n),
        };
        held.extend((0..=6).filter(|_| deep).map(under));
        held.extend((0..4).map(|n| {
            let mut other = Cert::ca("X", 20 + n, "R", ROOT);
            other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(5);
            other
        }));
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("X", 5, AT - 10, Some(LEAF)),
            listing("R", ROOT, AT - 60, None),
            listing("S", 9, AT - 60, None),
        ];
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let mut store = store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls);
        store.add_roots(&Cert::ca("S", 9, "S", 9).der()).unwrap();
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let held: Vec<_> = held.iter().map(decoded).collect();
        let leaf = decoded(&Cert::leaf("signer", LEAF, "X", CA));
        searched(&store, &leaf, &held, None, &Budget::default()).unwrap_err()
    };
    for deep in [false, true] {
        let error = error(deep);
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{deep}");
        assert_eq!(error.details()["resource"], "crl_signers", "{deep}");
    }
}

/// certificatePolicies of 300 policies: two certificates that carry it take
/// more than half the policy steps of a search (PATH-029).
fn policies() -> Vec<u8> {
    let listed: Vec<Vec<u8>> = (0..3u8)
        .flat_map(|a| (0..100u8).map(move |b| (a, b)))
        .map(|(a, b)| tlv(0x30, &tlv(0x06, &[0x2a, 3, a, b])))
        .collect();
    forge::extension(&forge::id_ce(32), false, &forge::seq(&listed))
}

/// So does one whose paths run out of policy steps: a revoked path tried first
/// must not hide the one that certifies the signer.
#[test]
fn a_crl_signers_search_out_of_policy_steps_fails_the_verification() {
    let judged = |order: [u8; 2], listed| {
        let issuer = Cert::ca("X", CA, "R", ROOT);
        let signer = Cert::ca("X", SIGNER, "P", 7).with(policies());
        let above =
            order.map(|number| numbered(Cert::ca("P", 7, "R", ROOT).with(policies()), number));
        let certificates = [&issuer, &signer, &above[0], &above[1]];
        let crls = [
            listing("X", CA, AT - 50, None),
            listing("X", SIGNER, AT - 10, listed),
            listing("P", 7, AT - 50, None),
            listing("R", ROOT, AT - 20, Some(60)),
        ];
        verified_among(&certificates, &crls, &Budget::default()).err()
    };
    let error = judged([61, 60], Some(LEAF)).unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    let error = judged([60, 61], Some(LEAF)).unwrap();
    assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(error.details()["reason"], "policy_tree_limit");
    assert_eq!(error.details()["certificate"]["subject"], "CN=signer");
    // One that lists nothing is not looked for beside the issuer's own.
    assert!(judged([60, 61], None).is_none());
}

/// PATH-023 and PATH-039 (PATH-T077): a path either refuses takes no policy
/// step (PATH-029), so the next path has those of the search. A sound first
/// path, here a revoked one, takes them and fails the signature.
#[test]
fn a_refused_path_leaves_the_policy_steps_to_the_next_path() {
    // `parent` issues the leaf's issuer; named as the root, it is self-issued.
    let judged = |parent: &str, refuse: &dyn Fn(Cert) -> Cert, costly: bool| {
        let costly = |cert: Cert| match costly {
            true => cert.with(policies()),
            false => cert,
        };
        let above = |number| costly(numbered(Cert::ca(parent, 7, "R", ROOT), number));
        let issuer = costly(Cert::ca("X", CA, parent, 7));
        let crls = [
            listing("X", CA, AT - 50, None),
            listing(parent, 7, AT - 50, None),
            listing("R", ROOT, AT - 20, Some(60)),
        ];
        let certificates = [&issuer, &refuse(above(60)), &above(61)];
        let said = verified_among(&certificates, &crls, &Budget::default());
        said.map(|_| ()).map_err(|error| error.code)
    };
    let unnamed = |mut cert: Cert| {
        let ski = tlv(0x06, &forge::id_ce(14));
        let extensions = cert.extensions.as_mut().unwrap();
        let before = extensions.len();
        extensions.retain(|one| !one[2..].starts_with(&ski));
        assert_eq!(extensions.len(), before - 1);
        cert
    };
    let constrained = |cert: Cert| cert.with(forge::name_constraints(None, None));
    for (parent, refuse) in [
        ("P", &constrained as &dyn Fn(Cert) -> Cert),
        ("R", &unnamed),
    ] {
        let revoked = Err(ErrorCode::CertificateRevoked);
        assert_eq!(judged(parent, &|cert| cert, true), revoked, "{parent}");
        assert_eq!(judged(parent, &|cert| cert, false), Ok(()), "{parent}");
        assert_eq!(judged(parent, refuse, true), Ok(()), "{parent}");
    }
}

/// The policy steps of one search are the most a CRL signer's takes, however
/// many paths it offers (PATH-029, CRL-078).
#[test]
fn a_crl_signers_candidate_paths_share_the_policy_steps_of_one_search() {
    let used = |paths: u8| {
        let issuer = Cert::ca("X", CA, "R", ROOT);
        let signer = Cert::ca("X", SIGNER, "P", 7).with(policies());
        let above: Vec<Cert> = (0..paths)
            .map(|number| {
                let above = Cert::ca("P", 7, "R", ROOT).with(policies());
                numbered(above, 60 + number)
            })
            .collect();
        let mut certificates = vec![&issuer, &signer];
        certificates.extend(&above);
        let budget = Budget::default();
        // No CRL of `P`: the signer has no status on any of its paths.
        let crls = [listing("X", SIGNER, AT - 50, None)];
        assert!(verified_among(&certificates, &crls, &budget).is_err());
        assert_eq!(budget.tally.searches.get(), 2);
        budget.tally.policy_steps.get()
    };
    let one = used(1);
    let limit = crate::trust::policy::MAX_POLICY_VISITS;
    assert!(one > limit / 2 && one <= limit);
    // The path that crosses the limit is the last to take a step.
    assert!(used(20) <= limit + one);
}

/// A partition for one role clears a CRL signer of that role alone (CRL-010).
#[test]
fn a_crl_signers_role_decides_which_partition_clears_it() {
    let a_ca = || Cert::ca("X", SIGNER, "P", 7);
    let not_a_ca = || Cert {
        extensions: Some(a_ca().extensions.unwrap()[1..].to_vec()),
        ..a_ca()
    };
    // onlyContainsUserCerts, then onlyContainsCACerts.
    for (role, clears_a_ca) in [(0x81, false), (0x82, true)] {
        let scope = [full_name(&[directory("P")]), tlv(role, &[0xff])];
        let scope = point(&forge::seq(&scope));
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            crl_under(&forge::name("P"), 7, vec![naming(7), scope], |_| {}),
        ];
        for (signer, clears) in [(a_ca(), clears_a_ca), (not_a_ca(), !clears_a_ca)] {
            let certificates = [
                &Cert::ca("X", CA, "R", ROOT),
                &signer,
                &Cert::ca("P", 7, "R", ROOT),
            ];
            let result = verified_among(&certificates, &crls, &Budget::default());
            assert_eq!(result.is_ok(), clears, "{role:#x}");
        }
    }
}

/// What the file's signer `leaf`, issued by the CA `X`, verifies to with `crls`
/// and the root's.
fn signed_by(leaf: &Cert, crls: &[Vec<u8>]) -> Result<(), ErrorCode> {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let root = crl("R", ROOT, |_| {});
    let crls: Vec<&[u8]> = crls.iter().chain([&root]).map(Vec::as_slice).collect();
    searched(
        &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls),
        &decoded(leaf),
        &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(leaf)],
        None,
        &Budget::default(),
    )
    .map(|_| ())
    .map_err(|error| error.code)
}

/// The CA `subject`, issued by the CA `X`, that may sign code.
fn ca_signer(subject: &str) -> Cert {
    Cert::ca(subject, LEAF, "X", CA).with(forge::eku(&[forge::CODE_SIGNING]))
}

/// So for a file's signer, which may be a CA (PATH-003): by its place on the
/// path a CRL for users only would clear a CA that the CRL for CAs revokes.
#[test]
fn a_files_signers_role_decides_which_partition_speaks_of_it() {
    let apart = Err(ErrorCode::InvalidCrl);
    let revoked = Err(ErrorCode::CertificateRevoked);
    let partition = |role: u8, listed: bool| {
        let scope = [full_name(&[directory("X")]), tlv(role, &[0xff])];
        let scope = point(&forge::seq(&scope));
        crl_under(&forge::name("X"), CA, vec![naming(CA), scope], |tbs| {
            tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 60, 1));
        })
    };
    const USERS: u8 = 0x81;
    const CAS: u8 = 0x82;
    let leaf = Cert::leaf("signer", LEAF, "X", CA);
    for (signer, own, other) in [(leaf, USERS, CAS), (ca_signer("signer"), CAS, USERS)] {
        assert_eq!(signed_by(&signer, &[partition(own, false)]), Ok(()));
        assert_eq!(signed_by(&signer, &[partition(own, true)]), revoked);
        assert_eq!(signed_by(&signer, &[partition(other, false)]), apart);
        let both = [partition(other, false), partition(own, true)];
        assert_eq!(signed_by(&signer, &both), revoked);
    }
}

/// A file's signer that is a CA (PATH-003) needs its issuer's CRL: one its own
/// key signed says nothing of it, also where it has its issuer's name. As the
/// configured root it is its own issuer, as any signer that is one.
#[test]
fn a_file_signer_that_is_a_ca_is_not_cleared_by_its_own_crl() {
    for name in ["signer", "X"] {
        let signer = ca_signer(name);
        let own = crl(name, LEAF, |_| {});
        let issuers = crl("X", CA, |_| {});
        let unknown = Err(ErrorCode::RevocationUnknown);
        assert_eq!(
            signed_by(&signer, core::slice::from_ref(&own)),
            unknown,
            "{name}"
        );
        assert_eq!(signed_by(&signer, &[own, issuers]), Ok(()), "{name}");
    }
    let root = Cert::ca("R", ROOT, "R", ROOT).with(forge::eku(&[forge::CODE_SIGNING]));
    let decoded = DecodedCertificate::decode(&root.der()).unwrap();
    let judged = |crls: &[&[u8]]| {
        let result = searched(
            &store(&root.der(), crls),
            &decoded,
            &[],
            None,
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(judged(&[]), Err(ErrorCode::RevocationUnknown));
    assert_eq!(judged(&[&crl("R", ROOT, |_| {})]), Ok(()));
}

/// PATH-039 on a CRL signer's own path: the rule is the one of any path, so a
/// CRL counts whose signer has no authorityKeyIdentifier, and does not where
/// the signer is self-issued.
#[test]
fn a_crl_signer_needs_an_authority_key_identifier_only_when_self_issued() {
    let unnamed = |mut cert: Cert| {
        let aki = tlv(0x06, &forge::id_ce(35));
        let extensions = cert.extensions.as_mut().unwrap();
        let before = extensions.len();
        extensions.retain(|one| !one[2..].starts_with(&aki));
        assert_eq!(extensions.len(), before - 1);
        cert
    };
    assert!(used(&unnamed(signer()), None));
    // `signer` revokes the leaf with a newer CRL than that of the CA `X` above
    // it, which clears it.
    let judged = |signer: &Cert| {
        let certificates = [
            &Cert::ca("X", CA, "R", ROOT),
            signer,
            &numbered(Cert::ca("X", 7, "R", ROOT), 90),
        ];
        let crls = [
            listing("X", SIGNER, AT - 10, Some(LEAF)),
            listing("X", 7, AT - 50, None),
        ];
        let result = verified_among(&certificates, &crls, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let signer = Cert::ca("X", SIGNER, "X", 7);
    assert_eq!(judged(&signer), Err(ErrorCode::CertificateRevoked));
    assert_eq!(judged(&unnamed(signer)), Ok(()));
}

/// CRL-008 where one CRL decides for two issuers of one name, here under the
/// key of the upper one: it must name that key by key identifier, as each of
/// two CRLs must, or it is not used, and the status is what it is without it.
#[test]
fn one_crl_for_two_issuers_of_one_name_must_name_its_key() {
    let by_serial = [
        tlv(0xa1, &tlv(0xa4, &forge::name("R"))),
        tlv(0x82, &[SIGNER]),
    ];
    let by_serial = extension("2.5.29.35", &forge::seq(&by_serial));
    let certificates = [&Cert::ca("X", CA, "X", SIGNER), &signer()];
    for (named, code) in [
        (naming(SIGNER), None),
        (by_serial, Some(ErrorCode::RevocationUnknown)),
    ] {
        let crls = [crl_under(&forge::name("X"), SIGNER, vec![named], |_| {})];
        let error = verified_among(&certificates, &crls, &Budget::default()).err();
        assert_eq!(error.map(|error| error.code), code);
    }
    // A CRL that failed under the lower issuer's key is reported then, as with
    // no other CRL, and nothing is asked for (CRL-018).
    let crls = [
        listing("X", SIGNER, AT - 50, None),
        crl_under(&forge::name("X"), SIGNER, vec![], |_| {}),
    ];
    let error = verified_among(&certificates, &crls, &Budget::default()).err();
    let error = error.unwrap();
    assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
    assert_eq!(error.details()["crl"]["sha256"], sha256(&crls[1]).as_str());
    assert!(!error.details().contains_key("certificates_without_crl"));
}

/// `forge::spki(byte)` with its point compressed: the same key.
fn compressed(byte: u8) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let key = forge::key(byte);
    let point = key.verifying_key().as_affine().to_encoded_point(true);
    let whole = forge::spki(byte);
    let whole = crate::x509_model::SubjectPublicKeyInfo::from_der(&whole).unwrap();
    let written = crate::x509_model::SubjectPublicKeyInfo {
        subject_public_key: BitString::from_bytes(point.as_bytes()).unwrap(),
        ..whole
    };
    written.to_der().unwrap()
}

/// No other signer speaks of a certificate through that certificate's own key,
/// however another certificate writes it: as the signer's, or above it.
#[test]
fn a_certificates_own_key_is_known_in_either_form_of_its_point() {
    let written = |cert: Cert, form: fn(u8) -> Vec<u8>, key: u8| Cert {
        spki: form(key),
        ..cert
    };
    for form in [forge::spki as fn(u8) -> Vec<u8>, compressed] {
        // `key` is the signer's and `above` that of the CA over it.
        let judged = |key: u8, above: u8, searches: usize| {
            let crls = [
                listing("X", key, AT - 50, None),
                listing("Y", above, AT - 50, None),
            ];
            let signer = written(Cert::ca("X", key, "Y", above), form, key);
            let over = numbered(written(Cert::ca("Y", above, "R", ROOT), form, above), 90);
            let on_path = Cert::ca("X", CA, "X", key);
            [Cert::ca("X", CA, "R", ROOT), on_path].map(|issuer| {
                let budget = Budget::default();
                let result = verified_among(&[&issuer, &signer, &over], &crls, &budget);
                // The leaf's own and those for the embedded signer.
                assert!(budget.tally.searches.get() <= searches);
                result.is_ok()
            })
        };
        assert_eq!(judged(SIGNER, 9, 2), [true; 2]);
        // A signer with the certificate's own key is not tried.
        assert_eq!(judged(LEAF, 9, 1), [false; 2]);
        assert_eq!(judged(SIGNER, LEAF, 3), [false; 2]);
    }
}

/// A CRL of `issuer` that key `key` signed at `this_update` and that lists
/// certificate `serial` with reason removeFromCRL.
fn releasing(issuer: &str, key: u8, this_update: u64, serial: u8) -> Vec<u8> {
    crl(issuer, key, |tbs| {
        tbs.this_update = at(this_update);
        tbs.revoked_certificates = Some(vec![RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                x509_cert::serial_number::SerialNumber::from(serial),
            ),
            revocation_date: at(this_update - 10),
            crl_entry_extensions: Some(vec![reason(8)]),
        }]);
    })
}

/// On a CRL signer's own path no other embedded signer is searched for, so
/// what one says against the signer is not known: a listing at least as new as
/// the deciding CRL, or a current CRL beside one that only releases the
/// signer, leaves it signing nothing.
#[test]
fn a_crl_signer_that_another_signers_crl_lists_signs_nothing() {
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let other = numbered(Cert::ca("R", 6, "R", ROOT), 60);
    let used = |own: Vec<u8>, others: Vec<u8>, beside: &Cert| {
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let crls = [listing("X", SIGNER, AT - 50, None), own, others];
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let result = searched(
            &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls),
            &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
            &[decoded(&issuer), decoded(&signer()), decoded(beside)],
            None,
            &Budget::default(),
        );
        if let Err(error) = &result {
            assert_eq!(error.code, ErrorCode::RevocationUnknown, "{error:?}");
        }
        result.is_ok()
    };
    let clean = || listing("R", ROOT, AT - 60, None);
    let lists = |this_update| listing("R", 6, this_update, Some(SIGNER));
    assert!(!used(clean(), lists(AT - 10), &other));
    assert!(!used(clean(), lists(AT - 60), &other));
    assert!(used(clean(), lists(AT - 70), &other));
    assert!(used(clean(), listing("R", 6, AT - 10, None), &other));
    // Nor one that is not current, or whose signer the file does not hold.
    assert!(used(clean(), lists(AT + 10), &other));
    let unrelated = numbered(Cert::ca("R", 7, "R", ROOT), 61);
    assert!(used(clean(), lists(AT - 10), &unrelated));
    // The root's own CRL releases the signer, which it does alone.
    let released = || releasing("R", ROOT, AT - 20, SIGNER);
    assert!(!used(released(), listing("R", 6, AT - 40, None), &other));
    assert!(used(released(), listing("R", 6, AT + 10, None), &other));
    assert!(used(released(), listing("R", 6, AT - 40, None), &unrelated));
}

/// `listing` of nothing, without nextUpdate.
fn undated(issuer: &str, key: u8, this_update: u64) -> Vec<u8> {
    crl(issuer, key, |tbs| {
        tbs.this_update = at(this_update);
        tbs.next_update = None;
    })
}

/// CRL-069: what the own path of a CRL signer relied on is named after what the
/// certificate's path did, with the signer: once where its CRL decided two
/// statuses, and not at all for a signer whose CRL decided none.
#[test]
fn a_crl_without_next_update_on_a_crl_signers_path_is_named_with_the_signer() {
    let signer = Cert::ca("X", SIGNER, "P", 7);
    let above = Cert::ca("P", 7, "R", ROOT);
    let named = |certificates: &[&Cert], crls: &[Vec<u8>]| {
        let path = verified_among(certificates, crls, &Budget::default()).unwrap();
        path.decided_without_next_update
    };
    let decided = |certificate: &Cert, crl: &[u8], signer: Option<&Cert>| {
        crate::result::DecidedWithoutNextUpdate {
            certificate_sha256: sha256(&certificate.der()),
            crl_sha256: sha256(crl),
            crl_signer_sha256: signer.map(|signer| sha256(&signer.der())),
        }
    };
    let of_p = undated("P", 7, AT - 50);
    let of_root = undated("R", ROOT, AT - 10);
    // The signer's CRL decides for the leaf and, `X` being issued by another
    // key of its own name, for its issuer.
    let issuer = Cert::ca("X", CA, "X", 9);
    let top = numbered(Cert::ca("X", 9, "R", ROOT), 90);
    let of_signer = listing("X", SIGNER, AT - 50, None);
    let crls = [of_signer.clone(), of_p.clone(), of_root.clone()];
    assert_eq!(
        named(&[&issuer, &top, &signer, &above], &crls),
        [
            decided(&top, &of_root, None),
            decided(&signer, &of_p, Some(&signer)),
            decided(&above, &of_root, Some(&signer)),
        ]
    );
    // A CRL signer whose CRL is older than another's decided nothing.
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let newer = Cert::ca("X", 5, "R", ROOT);
    let crls = [of_signer.clone(), listing("X", 5, AT - 20, None), of_p];
    let certificates = [&issuer, &signer, &above, &newer];
    assert_eq!(named(&certificates, &crls), []);
    let of_signer = listing("X", SIGNER, AT - 10, None);
    let crls = [of_signer, crls[1].clone(), crls[2].clone()];
    assert_eq!(
        named(&certificates, &crls),
        [decided(&signer, &crls[2], Some(&signer))]
    );
    // One on both paths is named for each.
    let issuer = Cert::ca("X", CA, "P", 7);
    let crls = [crls[0].clone(), of_root.clone(), listing("P", 7, AT, None)];
    assert_eq!(
        named(&[&issuer, &above, &signer], &crls),
        [
            decided(&above, &of_root, None),
            decided(&above, &of_root, Some(&signer)),
        ]
    );
}

/// LIMIT-007: what an answer says of the own paths of a path's CRL signers fits
/// in what the 8 KiB for each certificate it names (`check_answer_size`,
/// `tests/spec.rs`) leave beside the longest names, 6 KiB each
/// (`a_name_at_the_cut_and_its_warnings_fit_the_allowance_of_a_name`), and the
/// path's own warnings: at a path of any length, each certificate decided by
/// another signer, whose path is as long as one may be.
#[test]
fn the_warnings_of_crl_signers_paths_fit_the_allowance_of_the_names() {
    use crate::domain::{DatedRevocationReason, NamedCertificate, WarnedPath, Warning};
    // With the comma after it in its list.
    fn written(value: &impl serde::Serialize) -> usize {
        serde_json::to_string(value).unwrap().len() + 1
    }
    let digest = || "f".repeat(64);
    let path = WarnedPath::Timestamp;
    let decided = |signer| {
        written(&Warning::DecidedWithoutNextUpdate {
            path,
            certificate_sha256: digest(),
            crl_sha256: digest(),
            crl_signer_sha256: signer,
        })
    };
    let listed = written(&Warning::RevokedAfterSigning {
        path,
        certificate_sha256: digest(),
        crl_sha256: digest(),
        revocation_time: u64::MAX,
        invalidity_time: Some(u64::MAX),
        reason: DatedRevocationReason::CessationOfOperation,
    });
    let named = written(&NamedCertificate {
        sha256: digest(),
        subject: Some("n".repeat(6 * 1024 - 2).into()),
        subject_length: None,
    });
    // The certificates below the root, each with a status.
    let longest = crate::trust::rssig_path::MAX_INTERMEDIATES + 1;
    for below in 1..=longest {
        // The path's, its root's and the `signer`.
        let names = below + 2;
        let own = below * decided(None) + listed;
        let of_signers = below * longest * decided(Some(digest()));
        let whole = names * named + own + of_signers;
        assert!(whole <= names * 8192, "{below}: {whole} octets");
    }
}

/// CRL-016: a listing of a CRL signer that does not count, and one that its
/// issuer's CRL releases, are logged as those of the certificate's path are,
/// with the signer, and only where the signer's CRL decided.
#[test]
fn a_listing_on_a_crl_signers_path_that_does_not_revoke_is_logged() {
    #[derive(Default)]
    struct Warned(std::sync::Mutex<Vec<alloc::string::String>>);
    impl crate::log::Logger for Warned {
        fn log(&self, record: &crate::log::Record<'_>) {
            if record.level == crate::log::Level::Warn {
                let message = alloc::format!("{}", record.message);
                self.0.lock().unwrap().push(message);
            }
        }
    }
    let signer = Cert::ca("X", SIGNER, "P", 7);
    let certificates = [
        &Cert::ca("X", CA, "R", ROOT),
        &signer,
        &Cert::ca("P", 7, "R", ROOT),
    ];
    let warned = |by: u8, of_p: &[Vec<u8>]| {
        let log = Warned::default();
        let budget = Budget::with_logger(Some(&log));
        let crls = [&[listing("X", by, AT - 50, None)], of_p].concat();
        verified_among(&certificates, &crls, &budget).unwrap();
        log.0.into_inner().unwrap()
    };
    let superseded = [
        listing("P", 7, AT - 40, Some(SIGNER)),
        listing("P", 7, AT - 20, None),
    ];
    let released = [releasing("P", 7, AT - 20, SIGNER)];
    let digest = sha256(&signer.der());
    let on = alloc::format!("certificate {digest} on the path of CRL signer {digest} is listed ");
    for (of_p, said) in [
        (&superseded[..], "by 1 authenticated CRL(s)"),
        (&released, "only with reasonCode removeFromCRL"),
    ] {
        let warned_of = warned(SIGNER, of_p);
        assert_eq!(warned_of.len(), 1, "{warned_of:?}");
        let expected = alloc::format!("{on}{said}");
        assert!(warned_of[0].starts_with(&expected), "{warned_of:?}");
        // The issuer's own CRL decides: no signer was relied on.
        assert_eq!(warned(CA, of_p), [""; 0]);
    }
}

/// The signer's own CRL is not another signer's: beside a CRL that only
/// releases the signer it does not count against it, so what it lists of the
/// leaf does.
#[test]
fn a_crl_signers_own_crl_says_nothing_of_the_signer() {
    let certificates = [
        &Cert::ca("X", CA, "R", ROOT),
        &Cert::ca("X", SIGNER, "X", CA),
    ];
    for own in [
        listing("X", CA, AT - 20, None),
        releasing("X", CA, AT - 20, SIGNER),
    ] {
        let crls = [own, listing("X", SIGNER, AT - 10, Some(LEAF))];
        let error = verified_among(&certificates, &crls, &Budget::default()).err();
        assert_eq!(error.unwrap().code, ErrorCode::CertificateRevoked);
    }
}

/// Another signer's listing leaves the signer signing nothing also where a key
/// above the signer's issuer, and not the issuer's own, clears it: one older
/// than that CRL, or in one that is not current, does not count.
#[test]
fn another_signers_listing_counts_beside_the_crl_that_clears_the_signer() {
    let used = |listed: &[u64]| {
        let certificates = [
            &Cert::ca("X", CA, "R", ROOT),
            &Cert::ca("X", SIGNER, "P", 7),
            &Cert::ca("P", 7, "P", 8),
            &Cert::ca("P", 8, "R", ROOT),
            &Cert::ca("P", 6, "R", ROOT),
        ];
        let mut crls = vec![
            listing("X", SIGNER, AT - 50, None),
            listing("P", 8, AT - 50, None),
        ];
        crls.extend(listed.iter().map(|&at| listing("P", 6, at, Some(SIGNER))));
        verified_among(&certificates, &crls, &Budget::default()).is_ok()
    };
    for (listed, expected) in [
        (&[AT - 10][..], false),
        (&[AT - 60], true),
        (&[AT + 10], true),
        // The newest counts, in either order.
        (&[AT - 10, AT - 60], false),
        (&[AT - 60, AT - 10], false),
    ] {
        assert_eq!(used(listed), expected, "{listed:?}");
    }
}

/// What the issuer's own CRL lists is cleared by no other key, also where the
/// CRL cannot be verified or is not current: the CRL's own failure is reported,
/// as with no other CRL. One that lists nothing is set aside.
#[test]
fn a_listing_of_the_issuers_own_that_does_not_count_is_not_cleared_by_another_key() {
    let signer = signer();
    let own = |listed: bool, this_update: u64, next_update: u64| {
        crl("X", CA, |tbs| {
            tbs.this_update = at(this_update);
            tbs.next_update = Some(at(next_update));
            tbs.revoked_certificates = listed.then(|| leaf_listed(this_update - 10, 1));
        })
    };
    let unsupported = |der: Vec<u8>| {
        let mut crl = CertificateList::from_der(&der).unwrap();
        // ecdsa-with-SHA1.
        let odd = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
        crl.tbs_cert_list.signature.oid = odd.into();
        crl.signature_algorithm.oid = odd.into();
        crl.to_der().unwrap()
    };
    let judged = |own: Vec<u8>, other: Vec<u8>| {
        let result = verified(&[&signer], &[own, other], None);
        result.map(|_| ()).map_err(|error| error.code)
    };
    let clean = || listing("X", SIGNER, AT - 10, None);
    for (listed, unread) in [(true, true), (false, false)] {
        for (own, code) in [
            (own(listed, AT - 100, AT - 60), ErrorCode::CrlExpired),
            (own(listed, AT + 10, AT + 60), ErrorCode::CrlNotYetValid),
            (
                unsupported(own(listed, AT - 20, AT + 60)),
                ErrorCode::InvalidCrl,
            ),
        ] {
            let expected = if unread { Err(code) } else { Ok(()) };
            assert_eq!(judged(own.clone(), clean()), expected);
            // A usable CRL of the issuer's own key decides beside it as before.
            assert_eq!(judged(own, listing("X", CA, AT - 5, None)), Ok(()));
        }
    }
    // One scoped to a point where the certificate lists none, or whose scope
    // cannot be read, is not known to leave it out; one for another point than
    // the certificate's is.
    let elsewhere = || full_name(&[directory("elsewhere")]);
    let scoped = |scope: Vec<u8>, other: Option<Extension>, listed: bool| {
        let mut named = vec![naming(CA), point(&scope)];
        named.extend(other);
        crl_under(&forge::name("X"), CA, named, |tbs| {
            tbs.this_update = at(AT - 20);
            tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 30, 1));
        })
    };
    let points = |name: Vec<u8>| {
        let points = forge::seq(&[forge::seq(&[name])]);
        forge::extension(&forge::id_ce(31), false, &points)
    };
    let leaf = || Cert::leaf("signer", LEAF, "X", CA);
    let invalid = Err(ErrorCode::InvalidCrl);
    let here = || leaf().with(points(full_name(&[directory("here")])));
    // A name whose value is text only as a UTF8String (0x0c).
    let acme = |tag: u8| {
        let value = [&[6, 3, 0x55, 4, 3][..], &tlv(tag, b"Acme_CA")].concat();
        let name = forge::seq(&[tlv(0x31, &tlv(0x30, &value))]);
        full_name(&[tlv(0xa4, &name)])
    };
    let at_acme = |tag: u8| leaf().with(points(acme(tag)));
    let beside_acme = || {
        // The GeneralNames of a fullName, as an extension.
        let names = tlv(0x30, &acme(0x13)[4..]);
        here().with(forge::extension(&forge::id_ce(18), false, &names))
    };
    let for_users = |name: Vec<u8>| forge::seq(&[name, tlv(0x81, &[0xff])]);
    let for_cas = |name: Vec<u8>| forge::seq(&[name, tlv(0x82, &[0xff])]);
    let both_roles = || forge::seq(&[tlv(0x81, &[0xff]), tlv(0x82, &[0xff])]);
    let unmatched = Err(ErrorCode::RevocationUnknown);
    // A CRL the reader rejects is not trusted to say what it is for.
    let unknown = Extension {
        critical: true,
        ..extension("1.2.3.4", &[5, 0])
    };
    for (leaf, scope, other, expected) in [
        (leaf(), forge::seq(&[elsewhere()]), None, invalid),
        (leaf(), tlv(0x30, &[0xff]), None, invalid),
        (here(), forge::seq(&[elsewhere()]), None, Ok(())),
        (here(), forge::seq(&[elsewhere()]), Some(unknown), invalid),
        // Where OpenSSL finds the names of the two equal and rssig does not,
        // on whichever side the other string type stands, or may match an
        // entry of the issuerAltName, it is not known to be for another.
        (at_acme(0x0c), forge::seq(&[acme(0x13)]), None, unmatched),
        (at_acme(0x13), forge::seq(&[acme(0x0c)]), None, unmatched),
        (beside_acme(), forge::seq(&[elsewhere()]), None, unmatched),
        // Nor is one for users alone, since the certificate is a user's.
        (at_acme(0x0c), for_users(acme(0x13)), None, unmatched),
        // One for CAs alone is, whatever its names.
        (at_acme(0x0c), for_cas(acme(0x13)), None, Ok(())),
        // One that names no point is not, by its role alone (CRL-006).
        (here(), forge::seq(&[tlv(0x82, &[0xff])]), None, unmatched),
        (here(), both_roles(), None, unmatched),
    ] {
        let judged = |listed: bool| {
            let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
            let crls = [
                scoped(scope.clone(), other.clone(), listed),
                clean(),
                listing("R", ROOT, AT - 60, None),
            ];
            let result = searched(
                &store(
                    &Cert::ca("R", ROOT, "R", ROOT).der(),
                    &crls.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                ),
                &decoded(&leaf),
                &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(&signer)],
                None,
                &Budget::default(),
            );
            result.map(|_| ()).map_err(|error| error.code)
        };
        assert_eq!(judged(true), expected);
        assert_eq!(judged(false), Ok(()));
    }
    // Nor what an expired one lists for the certificate's own point, though a
    // point with reasons or a cRLIssuer, or a name that cannot be matched, lets
    // no CRL show it good (CRL-010).
    let here_name = || full_name(&[directory("here")]);
    let listed_with = |part: Option<Vec<u8>>| {
        let fields: Vec<_> = [here_name()].into_iter().chain(part).collect();
        leaf().with(forge::extension(
            &forge::id_ce(31),
            false,
            &forge::seq(&[forge::seq(&fields)]),
        ))
    };
    // keyCompromise.
    let reasons = tlv(0x81, &[6, 0x40]);
    let issuer = tlv(0xa2, &directory("X"));
    let undecodable = forge::extension(&forge::id_ce(18), false, &[5, 0]);
    let elsewhere_undecodable = here().with(undecodable);
    let unknown = ErrorCode::RevocationUnknown;
    for (leaf, name, expected) in [
        (listed_with(None), here_name(), ErrorCode::CrlExpired),
        (listed_with(Some(reasons)), here_name(), unknown),
        (listed_with(Some(issuer)), here_name(), unknown),
        (elsewhere_undecodable, elsewhere(), unknown),
    ] {
        let judged = |listed: bool| {
            let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
            let named = vec![naming(CA), point(&forge::seq(std::slice::from_ref(&name)))];
            let own = crl_under(&forge::name("X"), CA, named, |tbs| {
                tbs.this_update = at(AT - 100);
                tbs.next_update = Some(at(AT - 60));
                tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 110, 1));
            });
            let crls = [own, clean(), listing("R", ROOT, AT - 60, None)];
            let result = searched(
                &store(
                    &Cert::ca("R", ROOT, "R", ROOT).der(),
                    &crls.each_ref().map(Vec::as_slice),
                ),
                &decoded(&leaf),
                &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(&signer)],
                None,
                &Budget::default(),
            );
            result.map(|_| ()).map_err(|error| error.code)
        };
        assert_eq!(judged(true), Err(expected));
        assert_eq!(judged(false), Ok(()));
    }
    // Nor does it clear what one lists whose issuer is spelled another way and
    // that names no key: with no algorithm rssig verifies, whose it is is not
    // known (CRL-018).
    let respelled = |listed: bool| {
        let respelled = crl_under(&forge::name("x"), CA, vec![], |tbs| {
            tbs.this_update = at(AT - 20);
            tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 30, 1));
        });
        unsupported(respelled)
    };
    assert_eq!(
        judged(respelled(true), clean()),
        Err(ErrorCode::RevocationUnknown)
    );
    assert_eq!(judged(respelled(false), clean()), Ok(()));
    // Nor what one lists that names a third key (CRL-003).
    let of_a_third = |listed: bool| {
        unsupported(crl_under(&forge::name("X"), CA, vec![naming(9)], |tbs| {
            tbs.this_update = at(AT - 20);
            tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 30, 1));
        }))
    };
    assert_eq!(
        judged(of_a_third(true), clean()),
        Err(ErrorCode::RevocationUnknown)
    );
    assert_eq!(judged(of_a_third(false), clean()), Ok(()));
    // An expired CRL of the other key says nothing beside its newer one.
    let stale = crl("X", SIGNER, |tbs| {
        tbs.this_update = at(AT - 100);
        tbs.next_update = Some(at(AT - 60));
        tbs.revoked_certificates = Some(leaf_listed(AT - 110, 1));
    });
    assert_eq!(judged(stale, clean()), Ok(()));
    // Nor does another key release it.
    let expired = own(true, AT - 100, AT - 60);
    let released = releasing("X", SIGNER, AT - 10, LEAF);
    assert_eq!(
        judged(own(false, AT - 100, AT - 60), released.clone()),
        Ok(())
    );
    // It then counts as revoked, as beside any other CRL (CRL-016).
    assert_eq!(
        judged(expired, released.clone()),
        Err(ErrorCode::CertificateRevoked)
    );
    // Nor what a current one lists that cannot be used for another reason,
    // though it is older.
    let unusable = |listed: bool| {
        let unknown = Extension {
            critical: true,
            ..extension("1.2.3.4", &[5, 0])
        };
        crl_under(&forge::name("X"), CA, vec![naming(CA), unknown], |tbs| {
            tbs.this_update = at(AT - 20);
            tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 30, 1));
        })
    };
    assert_eq!(judged(unusable(false), released.clone()), Ok(()));
    assert_eq!(
        judged(unusable(true), released.clone()),
        Err(ErrorCode::CertificateRevoked)
    );
    // The error names the CRL that revokes, not the newer one that releases.
    let revokes = unusable(true);
    let error = verified(&[&signer], &[revokes.clone(), released], None).err();
    assert_eq!(
        error.unwrap().details()["crl"]["sha256"],
        sha256(&revokes).as_str()
    );
}

/// A CRL signer's path ends at the configured root the certificate's path
/// ends at (RFC 5280 section 6.3.3 (f)), not at another of the same name.
#[test]
fn a_crl_signer_under_another_root_of_the_roots_name_signs_nothing() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    for (under, expected) in [(ROOT, None), (9, Some(ErrorCode::RevocationUnknown))] {
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("R", ROOT, AT - 50, None),
        ];
        let mut store = store(&Cert::ca("R", ROOT, "R", ROOT).der(), &[&crls[0], &crls[1]]);
        store
            .add_roots(&numbered(Cert::ca("R", 9, "R", 9), 77).der())
            .unwrap();
        let result = searched(
            &store,
            &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
            &[
                decoded(&Cert::ca("X", CA, "R", ROOT)),
                decoded(&Cert::ca("X", SIGNER, "R", under)),
            ],
            None,
            &Budget::default(),
        );
        assert_eq!(result.err().map(|error| error.code), expected);
    }
}

/// CRL-068: a revoked certificate of the key that signed a CRL does not speak
/// for another certificate of that key, whichever the file holds first.
#[test]
fn a_crl_signer_is_certified_beside_a_revoked_certificate_of_its_key() {
    let [revoked, good] = [71, 70].map(|number| numbered(signer(), number));
    for held in [[&revoked, &good], [&good, &revoked]] {
        let certificates = [&Cert::ca("X", CA, "R", ROOT), held[0], held[1]];
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("R", ROOT, AT - 10, Some(71)),
        ];
        verified_among(&certificates, &crls, &Budget::default()).unwrap();
    }
}

/// CRL-042: a configured root without a subjectKeyIdentifier cannot disprove
/// that a CRL names its key, but the CRL is another certified key's when that
/// key signed it, and forged when no such key did.
#[test]
fn a_crl_of_another_key_is_used_beside_a_root_without_a_key_identifier() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let mut root = Cert::ca("R", ROOT, "R", ROOT);
    // Its subjectKeyIdentifier.
    root.extensions.as_mut().unwrap().remove(1);
    // The root's own CRL is for CA certificates alone.
    let scope = [full_name(&[directory("R")]), tlv(0x82, &[0xff])];
    let own = crl_under(
        &forge::name("R"),
        ROOT,
        vec![naming(ROOT), point(&forge::seq(&scope))],
        |_| {},
    );
    let store = store(&root.der(), &[&own, &listing("R", SIGNER, AT - 50, None)]);
    let judged = |embedded: &[Cert]| {
        let result = searched(
            &store,
            &decoded(&Cert::leaf("signer", LEAF, "R", ROOT)),
            &embedded.iter().map(decoded).collect::<Vec<_>>(),
            None,
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(judged(&[Cert::ca("R", SIGNER, "R", ROOT)]), Ok(()));
    assert_eq!(judged(&[]), Err(ErrorCode::InvalidCrlSignature));
}

/// A CRL signer's search has the policy steps of a search to itself: those the
/// certificate's own search took are not taken from it (PATH-029, CRL-078).
#[test]
fn a_crl_signers_search_has_policy_steps_of_its_own() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let crls = [
        listing("X", SIGNER, AT - 50, None),
        listing("P", 7, AT - 50, None),
        listing("R", ROOT, AT - 50, None),
    ];
    let budget = Budget::default();
    let result = searched(
        &store(
            &Cert::ca("R", ROOT, "R", ROOT).der(),
            &crls.each_ref().map(Vec::as_slice),
        ),
        &decoded(&Cert::leaf("signer", LEAF, "X", CA).with(policies())),
        &[
            decoded(&Cert::ca("X", CA, "R", ROOT).with(policies())),
            decoded(&Cert::ca("X", SIGNER, "P", 7).with(policies())),
            decoded(&Cert::ca("P", 7, "R", ROOT).with(policies())),
        ],
        None,
        &budget,
    );
    assert!(result.is_ok());
    assert!(budget.tally.policy_steps.get() > crate::trust::policy::MAX_POLICY_VISITS);
}

/// CRL-008 does not end the search where a CRL of another key brought the path
/// there: the path has no status, and the next is tried,
/// whichever the file holds first.
#[test]
fn a_path_ambiguous_by_a_crl_of_another_key_leaves_the_next_one_to_be_tried() {
    let by_serial = [tlv(0xa1, &tlv(0xa4, &forge::name("R"))), tlv(0x82, &[9])];
    let by_serial = extension("2.5.29.35", &forge::seq(&by_serial));
    let nine = numbered(Cert::ca("X", 9, "R", ROOT), 9);
    let through = numbered(Cert::ca("X", CA, "X", SIGNER), 50);
    let above = numbered(signer(), 51);
    let direct = numbered(Cert::ca("X", CA, "R", ROOT), 52);
    let crls = [
        listing("X", CA, AT - 50, None),
        crl_under(&forge::name("X"), 9, vec![by_serial], |_| {}),
    ];
    for held in [
        [&through, &above, &direct, &nine],
        [&direct, &through, &above, &nine],
    ] {
        verified_among(&held, &crls, &Budget::default()).unwrap();
    }
    let error = verified_among(&[&through, &above, &nine], &crls, &Budget::default());
    assert_eq!(error.err().unwrap().code, ErrorCode::RevocationUnknown);
}

/// Beside another certificate that a CRL of another key cleared, one that no CRL
/// but its issuer's own cleared keeps that status on an ambiguous path: it is
/// CRL-008's, and ends the search though a later path passes.
#[test]
fn a_status_of_the_issuers_own_crl_stays_on_a_path_another_keys_crl_shares() {
    let path = [
        &numbered(Cert::ca("X", CA, "X", 8), 50),
        &numbered(Cert::ca("X", 8, "R", ROOT), 51),
        &numbered(signer(), 52),
    ];
    let direct = numbered(Cert::ca("X", CA, "R", ROOT), 53);
    let crls = [
        // The leaf's issuer's own, that names no key.
        crl_under(&forge::name("X"), CA, vec![], |_| {}),
        listing("X", 8, AT - 50, None),
        // Read beside it for its listing, which the signing time discounts.
        crl("X", SIGNER, |tbs| {
            tbs.this_update = at(AT - 40);
            tbs.revoked_certificates = Some(leaf_listed(AT - 300, 5));
        }),
    ];
    let ambiguous = |held: &[&Cert]| {
        let error = signed_among(held, &crls, Some(AT - 500), &Budget::default());
        let error = error.err().unwrap();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
        assert_eq!(error.details()["reason"], "ambiguous_issuer_keys");
    };
    ambiguous(&path);
    ambiguous(&[path[0], path[1], path[2], &direct]);
}

/// Of the CRLs of two other keys the newest decides, as of the issuer's own
/// (CRL-016): an older listing by the second key does not count.
#[test]
fn the_newest_crl_of_two_other_keys_decides() {
    let certificates = [
        &Cert::ca("X", CA, "R", ROOT),
        &numbered(signer(), 70),
        &numbered(Cert::ca("X", 6, "R", ROOT), 71),
    ];
    for (listed, code) in [
        (AT - 60, None),
        (AT - 40, Some(ErrorCode::CertificateRevoked)),
    ] {
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("X", 6, listed, Some(LEAF)),
        ];
        let result = verified_among(&certificates, &crls, &Budget::default());
        assert_eq!(result.err().map(|error| error.code), code);
    }
}

/// The configured root's key signs for another issuer only when the root has
/// that issuer's name.
#[test]
fn the_configured_roots_key_signs_only_for_its_name() {
    for (root, used) in [("X", true), ("R", false)] {
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let crls = [
            listing("X", ROOT, AT - 50, None),
            listing(root, ROOT, AT - 60, None),
        ];
        let result = searched(
            &store(
                &Cert::ca(root, ROOT, root, ROOT).der(),
                &[&crls[0], &crls[1]],
            ),
            &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
            &[decoded(&Cert::ca("X", CA, root, ROOT))],
            None,
            &Budget::default(),
        );
        assert_eq!(result.is_ok(), used, "{root}");
    }
}

/// A key above the issuer signs a CRL for it only when the CRL names that
/// key's certificate (CRL-007).
#[test]
fn a_crl_names_the_key_higher_on_the_path_that_signed_it() {
    let issuer = Cert::ca("X", CA, "P", 7);
    let between = Cert::ca("P", 7, "X", SIGNER);
    for (named, used) in [(SIGNER, true), (9, false)] {
        let by_signer = |extensions: Vec<Extension>, before: u64| {
            crl_under(&forge::name("X"), SIGNER, extensions, |tbs| {
                tbs.this_update = at(AT - before);
            })
        };
        let crls = [
            by_signer(vec![naming(named)], 50),
            listing("P", 7, AT - 50, None),
            // The newer one decides for the CA below that key.
            by_signer(vec![naming(SIGNER), ca_only()], 20),
        ];
        let result = verified_among(&[&issuer, &between, &signer()], &crls, &Budget::default());
        assert_eq!(result.is_ok(), used, "{named}");
    }
}

/// The issuingDistributionPoint of a partition of `X` for CA certificates.
fn ca_only() -> Extension {
    let scope = [full_name(&[directory("X")]), tlv(0x82, &[0xff])];
    point(&forge::seq(&scope))
}

/// A CA that may not sign CRLs is what a separate CRL signer is for: its own
/// KeyUsage says nothing of the signer's CRL.
#[test]
fn a_crl_signer_signs_for_an_issuer_that_may_not() {
    // keyCertSign alone.
    let usage = forge::extension(&forge::id_ce(15), true, &[3, 2, 2, 0b100]);
    let issuer = Cert::ca("X", CA, "R", ROOT).with(usage);
    let judged = |key: u8| {
        let crls = [listing("X", key, AT - 50, None)];
        let result = verified_among(&[&issuer, &signer()], &crls, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(judged(SIGNER), Ok(()));
    assert_eq!(judged(CA), Err(ErrorCode::InvalidKeyUsage));
}

/// LIMIT-011: the signers a CRL names are tried in the order the file holds
/// them, and none after the one that is certified.
#[test]
fn a_crl_signer_found_within_the_bound_ends_the_tries() {
    let others: Vec<Cert> = (0..8u8)
        .map(|number| {
            let mut other = Cert::ca("X", 20 + number, "R", ROOT);
            other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(SIGNER);
            other
        })
        .collect();
    let crls = [crl("X", SIGNER, |_| {})];
    let signer = signer();
    let mut held: Vec<&Cert> = vec![&signer];
    held.extend(&others);
    verified(&held, &crls, None).unwrap();
    held.rotate_left(1);
    let error = verified(&held, &crls, None).unwrap_err();
    assert_eq!(error.details()["resource"], "crl_signers");
}

/// The path checks of `signer`, beside no other certificate and no root.
fn evaluator_of<'a>(
    signer: &'a DecodedCertificate,
    crls: &'a [LoadedCrl],
    budget: &'a Budget<'a>,
) -> PathEvaluator<'a, 'a> {
    PathEvaluator {
        signer,
        embedded: &[],
        eku_free: false,
        roots_with_eku: &[],
        anchor_certificates: &[],
        anchor_crl_sign: &[],
        crls,
        crl_signers: CrlSigners::new(&[], Builder::candidates(&[], &budget.trust), &[]),
        refused: loading::RefusedCrls {
            bodies: &[],
            names: &budget.trust.claimed,
        },
        now: AT,
        revocation: true,
        lifetime_signed_at: None,
        signer_signed_at: None,
        fractional_at: None,
        policy_inputs: &PolicyInputs::RSSIG,
        policy_steps: Default::default(),
        reads_otherwise: Default::default(),
        without_bodies: Default::default(),
        budget,
        state: Default::default(),
    }
}

/// An embedded certificate that a CRL names as its signer may have a key as
/// long as the file: a search and the CRLs keep what their signatures are under
/// it by its digest, a CRL that outlives the certificate included, and each
/// `IssuerKey` shares the certificate's copy (LIMIT-011).
#[test]
fn the_crls_checked_under_a_key_hold_none_of_it() {
    let signer = DecodedCertificate::decode(&signer().der()).unwrap();
    let key = IssuerKey::of(&signer, false).unwrap();
    let crls: Vec<_> = (0..3)
        .map(|n| LoadedCrl::load(&listing("X", SIGNER, AT - n, None)).unwrap())
        .collect();
    let budget = Budget::default();
    let evaluator = evaluator_of(&signer, &crls, &budget);
    let read = signer.scope().identity(&signer).unwrap();
    assert!(core::ptr::eq(&*key.spki, &*read.spki));
    let digest: [u8; 32] = {
        let digest = crate::crypto::Hash::Sha256.digest(&read.spki);
        digest.try_into().unwrap()
    };
    for (index, crl) in crls.iter().enumerate() {
        assert_eq!(evaluator.crl_signature(index, crl, &key), Ok(Some(true)));
        assert!(crl.signatures.borrow().keys().eq([&digest]));
        let kept = &evaluator.state.borrow().signatures;
        assert!(kept[&index].keys().eq([&digest]));
    }
}

/// The path checks whose CRL signers are chosen among `held`.
fn evaluator_among<'a>(
    held: &'a [&'a DecodedCertificate],
    crls: &'a [LoadedCrl],
    budget: &'a Budget<'a>,
) -> PathEvaluator<'a, 'a> {
    PathEvaluator {
        crl_signers: CrlSigners::new(held, Builder::candidates(&[], &budget.trust), &[]),
        ..evaluator_of(held[0], crls, budget)
    }
}

/// A CRL of `X` whose authorityKeyIdentifier holds `fields`.
fn identifying(fields: &[Vec<u8>]) -> LoadedCrl {
    let identifier = extension("2.5.29.35", &forge::seq(fields));
    LoadedCrl::load(&crl_under(
        &forge::name("X"),
        SIGNER,
        vec![identifier],
        |_| {},
    ))
    .unwrap()
}

/// The authorityCertIssuer of these directoryNames.
fn issuers(names: &[&str]) -> Vec<u8> {
    let names = names.iter().map(|name| tlv(0xa4, &forge::name(name)));
    tlv(0xa1, &names.collect::<Vec<_>>().concat())
}

/// What a search keeps of the certificates a CRL names is bounded by the tries
/// it has (LIMIT-011) and not by the certificates, whether CRLs name them by
/// one key identifier or by issuer names of which one is unlike: a caller's
/// store may hold any number of CRLs that name every certificate of the file.
#[test]
fn a_crl_keeps_no_more_signers_than_an_ask_can_reach() {
    let nine = || tlv(0x82, &[9]);
    for keys in [1, 5, 100] {
        let named: Vec<_> = (0..100)
            .map(|n| numbered(named_as("X", 20 + n % keys, SIGNER, 0), 9))
            .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap())
            .collect();
        let held: Vec<_> = named.iter().collect();
        let crls: Vec<_> = (0..40)
            .map(|n| match n % 2 {
                0 => identifying(&[tlv(0x80, &[SIGNER; 4])]),
                _ => identifying(&[issuers(&["nobody", &std::format!("{n}")]), nine()]),
            })
            .collect();
        let budget = Budget::default();
        let evaluator = evaluator_among(&held, &crls, &budget);
        for (index, crl) in crls.iter().enumerate() {
            let kept = evaluator.named_signers(index, crl, super::Reading::Own);
            assert_eq!(kept.len(), if keys == 1 { 9 } else { 18 }, "{keys} {index}");
            assert_eq!(size_of_val(&*kept), 4 * kept.len());
        }
    }
}

/// What a CRL keeps of the certificates it names is all that an ask can reach
/// for a certificate of any key: the first nine of other keys, one more than
/// the tries a search has (LIMIT-011), in the file's order, and that it names
/// one at all. Which it names is as for a walk of them all, for each form of
/// its authorityKeyIdentifier and of theirs.
#[test]
fn what_a_crl_keeps_serves_every_own_key() {
    // The kinds of certificates, each under four keys, and the CRLs with the
    // kinds they name.
    let of = |serial, issuer: &str, subject: &str, identifier: Option<Vec<u8>>| {
        let certificate = |key: u8| {
            let mut cert = numbered(Cert::ca(subject, key, issuer, 91), serial);
            let extensions = cert.extensions.as_mut().unwrap();
            match identifier.clone() {
                Some(value) => extensions[1] = forge::extension(&forge::id_ce(14), false, &value),
                None => drop(extensions.remove(1)),
            }
            DecodedCertificate::decode(&cert.der()).unwrap()
        };
        (20..24).map(certificate).collect::<Vec<_>>()
    };
    let octets = |value: &[u8]| Some(tlv(4, value));
    let kinds = [
        of(9, "nobody", "X", octets(&[SIGNER; 4])),
        of(9, "nobody", "X", None),
        of(9, "also", "X", Some(vec![5, 0])),
        of(8, "nobody", "X", octets(&[])),
        of(9, "third", "X", octets(&[SIGNER; 4])),
        of(9, "nobody", "Y", octets(&[SIGNER; 4])),
        of(8, "also", "X", octets(&[7])),
    ];
    let (key, nine) = (|| tlv(0x80, &[SIGNER; 4]), || tlv(0x82, &[9]));
    let unread = extension("2.5.29.35", &[5, 0]);
    let unread = crl_under(&forge::name("X"), SIGNER, vec![unread], |_| {});
    let none = crl_under(&forge::name("X"), SIGNER, vec![], |_| {});
    let forms: [(LoadedCrl, &[usize]); 9] = [
        (identifying(&[key()]), &[0, 4]),
        (identifying(&[tlv(0x80, &[])]), &[3]),
        // The key identifier alone decides beside a serial number.
        (identifying(&[key(), issuers(&["also"]), nine()]), &[0, 4]),
        (identifying(&[issuers(&["nobody"]), nine()]), &[0, 1]),
        (
            identifying(&[issuers(&["also", "NOBODY"]), nine()]),
            &[0, 1, 2],
        ),
        (identifying(&[nine()]), &[]),
        (identifying(&[issuers(&["nobody"])]), &[]),
        (LoadedCrl::load(&unread).unwrap(), &[]),
        (LoadedCrl::load(&none).unwrap(), &[]),
    ];
    // A fixed sequence of numbers, the same on every run.
    let mut state = 1u32;
    let mut next = |below: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) as usize % below
    };
    let values: Vec<_> = (20..25)
        .map(|key| crate::trust::issuer_key::key_value(&forge::spki(key)).to_vec())
        .collect();
    for order in 0..40 {
        // Each kind and key, the first key the more often the later the order.
        let at: Vec<_> = (0..150)
            .map(|_| (next(7), if next(40) < order { 0 } else { next(4) }))
            .collect();
        let held: Vec<_> = at.iter().map(|&(kind, key)| &kinds[kind][key]).collect();
        let budget = Budget::default();
        for (form, (crl, names)) in forms.iter().enumerate() {
            let evaluator = evaluator_among(&held, core::slice::from_ref(crl), &budget);
            let kept = evaluator.named_signers(0, crl, super::Reading::Own);
            let named = || (0..at.len()).filter(|&n| names.contains(&at[n].0));
            assert_eq!(kept.is_empty(), named().next().is_none(), "{order} {form}");
            // The last is no certificate's.
            for (own, value) in values.iter().enumerate() {
                let others = named().filter(|&n| at[n].1 != own).take(9);
                let signers = &evaluator.crl_signers;
                let asked = signers.of_other_keys(&kept, value).take(9);
                assert!(
                    asked.map(|signer| signer.at as usize).eq(others),
                    "{order} {form} {own}"
                );
            }
        }
    }
}

/// The ninth try is refused though every certificate a CRL names has one key,
/// or nine of the leaf's own stand before them (LIMIT-011): eight tried in vain
/// leave the leaf without a status, and nine end the verification.
#[test]
fn the_ninth_try_is_refused_whichever_keys_a_crl_names() {
    let crls = [crl("X", SIGNER, |_| {})];
    let judged = |own: u16, others: u16, key: fn(u16) -> u8| {
        let own = (0..own).map(|n| named_as("X", LEAF, SIGNER, n));
        let others = (0..others).map(|n| named_as("X", key(n), SIGNER, 100 + n));
        let held: Vec<_> = own.chain(others).collect();
        verified(&held.iter().collect::<Vec<_>>(), &crls, None).unwrap_err()
    };
    let keys: [fn(u16) -> u8; 2] = [|_| 20, |n| 20 + n as u8];
    for (own, key) in [(0, keys[0]), (9, keys[1])] {
        assert_eq!(judged(own, 8, key).code, ErrorCode::RevocationUnknown);
        let error = judged(own, 9, key);
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details()["resource"], "crl_signers");
    }
}

/// Certificates that one CRL names by two issuer names are tried in the order
/// the file holds them, whichever name each has: the signer is the eighth, or
/// the ninth and refused, and standing first it is tried alone (LIMIT-011).
#[test]
fn signers_named_by_two_issuer_names_are_tried_in_the_files_order() {
    let identifier = [issuers(&["nobody", "R"]), tlv(0x82, &[9])];
    let identifier = extension("2.5.29.35", &forge::seq(&identifier));
    let crls = [crl_under(
        &forge::name("X"),
        SIGNER,
        vec![identifier],
        |_| {},
    )];
    // Those of `R` it certified, but their keys did not sign the CRL.
    let other = |n: u8| match n % 2 {
        0 => numbered(Cert::ca("X", 20 + n, "nobody", 91), 9),
        _ => numbered(Cert::ca("X", 20 + n, "R", ROOT), 9),
    };
    let signer = numbered(signer(), 9);
    let judged = |before: u8, after: u8| {
        let mut held: Vec<_> = (0..before).map(other).collect();
        held.push(signer.clone());
        held.extend((0..after).map(other));
        verified(&held.iter().collect::<Vec<_>>(), &crls, None)
    };
    judged(7, 0).unwrap();
    let error = judged(8, 0).unwrap_err();
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.details()["resource"], "crl_signers");
    // Eight of each name behind it.
    judged(0, 16).unwrap();
}

/// A key is the same however its SubjectPublicKeyInfo writes it, and two
/// points with different x coordinates are two.
#[test]
fn a_key_is_compared_by_value() {
    use crate::trust::issuer_key::key_value;
    let ec = [forge::spki(CA), compressed(CA)].map(|spki| key_value(&spki).to_vec());
    assert_eq!(ec[0], ec[1]);
    assert_eq!(ec[0].len(), 32);
    assert_ne!(ec[0], key_value(&forge::spki(LEAF)));
    // rsaEncryption with its NULL parameters, and without them.
    let rsa = |parameters: &[u8], key: u8| {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
        let algorithm = [tlv(0x06, &oid), parameters.to_vec()].concat();
        key_value(&forge::seq(&[tlv(0x30, &algorithm), tlv(0x03, &[0, key])])).to_vec()
    };
    assert_eq!(rsa(&[5, 0], 1), rsa(&[], 1));
    assert_ne!(rsa(&[5, 0], 1), rsa(&[5, 0], 2));
    assert_eq!(key_value(&[1, 2]), [1, 2]);
}

/// One CRL that names no key and that the issuers' own key signed decides for
/// two issuers of one name whose certificates write that key two ways: they are
/// one issuer to it, whichever the file holds first, and CRL-008 has two CRLs
/// or another key's to tell apart.
#[test]
fn one_crl_of_a_key_written_two_ways_is_not_ambiguous() {
    let lower = numbered(Cert::ca("X", CA, "X", CA), 50);
    let upper = Cert {
        spki: compressed(CA),
        ..numbered(Cert::ca("X", CA, "R", ROOT), 51)
    };
    let crls = [crl_under(&forge::name("X"), CA, vec![], |_| {})];
    for held in [[&lower, &upper], [&upper, &lower]] {
        verified_among(&held, &crls, &Budget::default()).unwrap();
    }
}

/// The revocation cross-check (PATH-022): of a path through a CA that permits
/// the signer's rfc822Name, webpki could find another without that CA, by the
/// same issuer's other certificate and the same CRL, so judges each alone.
#[test]
fn an_email_constraint_webpki_finds_a_path_around_is_no_disagreement() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let permits = |host: &str| forge::name_constraints(Some(&[forge::email(host)]), None);
    let lower = |host: &str| numbered(Cert::ca("X", CA, "X", CA), 50).with(permits(host));
    let upper = Cert {
        spki: compressed(CA),
        ..numbered(Cert::ca("X", CA, "R", ROOT), 51)
    };
    let leaf =
        Cert::leaf("signer", LEAF, "X", CA).with(forge::san(&[forge::email("a@example.com")]));
    let crl = crl_under(&forge::name("X"), CA, vec![], |_| {});
    let root = listing("R", ROOT, AT - 60, None);
    for host in ["example.com", "example.org"] {
        for held in [[&lower(host), &upper], [&upper, &lower(host)]] {
            searched(
                &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &[&crl, &root]),
                &decoded(&leaf),
                &held.map(decoded),
                None,
                &Budget::default(),
            )
            .unwrap();
        }
    }
}

/// The same where another path through the same certificates has comparisons
/// past webpki's fatal limit.
#[test]
fn an_email_constraint_webpki_reaches_its_comparison_limit_under_is_no_disagreement() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let dns = |count: usize, under: &str| -> Vec<_> {
        (0..count)
            .map(|at| forge::dns(&alloc::format!("n{at}.{under}")))
            .collect()
    };
    let mut subtrees = dns(499, "excluded.test");
    subtrees.push(forge::email("example.org"));
    let anchor =
        Cert::ca("R", ROOT, "R", ROOT).with(forge::name_constraints(None, Some(&subtrees)));
    let lower = numbered(Cert::ca("X", CA, "X", CA), 50);
    let upper = Cert {
        spki: compressed(CA),
        ..numbered(Cert::ca("X", CA, "R", ROOT), 51)
    };
    let mut names = dns(400, "example.com");
    names.push(forge::email("a@example.com"));
    let leaf = Cert::leaf("signer", LEAF, "X", CA).with(forge::san(&names));
    let crl = crl_under(&forge::name("X"), CA, vec![], |_| {});
    let root = listing("R", ROOT, AT - 60, None);
    for held in [[&lower, &upper], [&upper, &lower]] {
        searched(
            &store(&anchor.der(), &[&crl, &root]),
            &decoded(&leaf),
            &held.map(decoded),
            None,
            &Budget::default(),
        )
        .unwrap();
    }
}

/// A partition whose issuingDistributionPoint names its point relative to its
/// issuer (CRL-T132) counts under another certified key as under the issuer's
/// own, for a certificate its name matches and for no other.
#[test]
fn a_relative_partition_of_another_key_is_read_as_the_issuers_own() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    // A distributionPoint `[0]` with nameRelativeToCRLIssuer `[1]`: `CN={name}`.
    let relative = |name: &str| {
        let attribute = [tlv(0x06, &[0x55, 4, 3]), tlv(0x0c, name.as_bytes())];
        tlv(0xa0, &tlv(0xa1, &forge::seq(&attribute)))
    };
    let points = forge::seq(&[forge::seq(&[relative("here")])]);
    let leaf = Cert::leaf("signer", LEAF, "X", CA).with(forge::extension(
        &forge::id_ce(31),
        false,
        &points,
    ));
    for key in [CA, SIGNER] {
        let judged = |name: &str, listed: bool| {
            let scope = point(&forge::seq(&[relative(name)]));
            let partition = crl_under(&forge::name("X"), key, vec![naming(key), scope], |tbs| {
                tbs.revoked_certificates = listed.then(|| leaf_listed(AT - 30, 1));
            });
            let root = listing("R", ROOT, AT - 60, None);
            let result = searched(
                &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &[&partition, &root]),
                &decoded(&leaf),
                &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(&signer())],
                None,
                &Budget::default(),
            );
            result.map(|_| ()).map_err(|error| error.code)
        };
        assert_eq!(judged("here", false), Ok(()), "{key}");
        assert_eq!(judged("here", true), Err(ErrorCode::CertificateRevoked));
        for listed in [false, true] {
            let elsewhere = judged("elsewhere", listed);
            assert_eq!(elsewhere, Err(ErrorCode::RevocationUnknown), "{key}");
        }
    }
    // Past CRL-010's cap of relative points no CRL's scope is matched, and a
    // full CRL beside the partition clears nothing.
    for (count, expected) in [(16, Ok(())), (17, Err(ErrorCode::InvalidCrl))] {
        let names: Vec<_> = (0..count)
            .map(|at| forge::seq(&[relative(&alloc::format!("p{at}"))]))
            .collect();
        let points = forge::extension(&forge::id_ce(31), false, &forge::seq(&names));
        let scope = point(&forge::seq(&[relative("elsewhere")]));
        let partition = crl_under(
            &forge::name("X"),
            SIGNER,
            vec![naming(SIGNER), scope],
            |_| {},
        );
        let full = listing("X", SIGNER, AT - 5, None);
        let root = listing("R", ROOT, AT - 60, None);
        let result = searched(
            &store(
                &Cert::ca("R", ROOT, "R", ROOT).der(),
                &[&partition, &full, &root],
            ),
            &decoded(&Cert::leaf("signer", LEAF, "X", CA).with(points)),
            &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(&signer())],
            None,
            &Budget::default(),
        );
        assert_eq!(result.map(|_| ()).map_err(|error| error.code), expected);
    }
}

/// A CRL whose signer's own status is not known clears and revokes nothing,
/// but no third key clears a certificate that a current one of them, at least
/// as new as the CRL that decides, lists. The issuer's own key does.
#[test]
fn a_listing_by_a_signer_without_a_status_is_not_cleared_by_another_key() {
    let (unknown, above) = (Cert::ca("X", 6, "P", 7), Cert::ca("P", 7, "R", ROOT));
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let signer = signer();
    let clean = || listing("X", SIGNER, AT - 50, None);
    let lists = |this_update: u64| listing("X", 6, this_update, Some(LEAF));
    let status = || listing("P", 7, AT - 50, None);
    let judged = |crls: &[Vec<u8>]| {
        let certificates = [&issuer, &signer, &unknown, &above];
        let result = verified_among(&certificates, crls, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let not_known = Err(ErrorCode::RevocationUnknown);
    assert_eq!(judged(&[clean()]), Ok(()));
    assert_eq!(judged(&[clean(), lists(AT - 10)]), not_known);
    assert_eq!(judged(&[clean(), lists(AT - 50)]), not_known);
    // Superseded, as the listing of a certified signer would be.
    assert_eq!(judged(&[clean(), lists(AT - 60)]), Ok(()));
    // One that does not list it changes nothing.
    assert_eq!(judged(&[clean(), listing("X", 6, AT - 10, None)]), Ok(()));
    // Nor does it beside the issuer's own, as before CRL-T092.
    let own = listing("X", CA, AT - 60, None);
    assert_eq!(judged(&[clean(), lists(AT - 10), own]), Ok(()));
    assert_eq!(
        judged(&[clean(), lists(AT - 10), status()]),
        Err(ErrorCode::CertificateRevoked)
    );
}

/// The doubt stands whichever of two certificates of the signer's key is tried
/// last: one that lacks a status or one that is expired.
#[test]
fn a_signer_without_a_status_is_in_doubt_beside_an_expired_certificate_of_its_key() {
    let (unknown, above) = (Cert::ca("X", 6, "P", 7), Cert::ca("P", 7, "R", ROOT));
    let mut expired = numbered(Cert::ca("X", 6, "R", ROOT), 70);
    expired.validity = forge::validity(AT - 1000, AT - 500);
    let (issuer, signer) = (Cert::ca("X", CA, "R", ROOT), signer());
    let crls = [
        listing("X", SIGNER, AT - 50, None),
        listing("X", 6, AT - 10, Some(LEAF)),
    ];
    for [first, second] in [[&unknown, &expired], [&expired, &unknown]] {
        let certificates = [&issuer, &signer, first, second, &above];
        let error = verified_among(&certificates, &crls, &Budget::default());
        assert_eq!(error.err().unwrap().code, ErrorCode::RevocationUnknown);
    }
}

/// A signer certified only under the certificate's own key signs nothing, and
/// what it lists is no doubt either: another key clears the certificate, but
/// not where that signer's path lacks a status.
#[test]
fn a_listing_by_a_signer_under_the_certificates_own_key_is_no_doubt() {
    let certificates = [
        &Cert::ca("X", CA, "R", ROOT),
        &signer(),
        &Cert::ca("X", 6, "P", LEAF),
        &Cert::ca("P", LEAF, "R", ROOT),
    ];
    let crls = [
        listing("X", SIGNER, AT - 50, None),
        listing("X", 6, AT - 10, Some(LEAF)),
        listing("P", LEAF, AT - 50, None),
    ];
    verified_among(&certificates, &crls, &Budget::default()).unwrap();
    // One that lacks a status too may be certified, for all that is known
    // (CRL-079).
    let unknown = verified_among(&certificates, &crls[..2], &Budget::default());
    assert_eq!(unknown.err().unwrap().code, ErrorCode::RevocationUnknown);
}

/// A source is asked first about the certificates of the file's own path, not
/// about those of a CRL signer's (CRL-T150): that signer's listing revokes at
/// once though another key's CRL gives the signer its status.
#[cfg(feature = "retrieval")]
#[test]
fn a_crl_signers_own_path_waits_for_no_source() {
    // The signer is issued by the root's other key, whose CRL is the root's.
    let certificates = [
        &Cert::ca("X", CA, "R", ROOT),
        &numbered(Cert::ca("X", SIGNER, "R", 9), 70),
        &numbered(Cert::ca("R", 9, "R", ROOT), 71),
    ];
    let judge = |crls: &[Vec<u8>], budget: &Budget| {
        let result = verified_among(&certificates, crls, budget);
        result.map(|_| ()).map_err(|error| error.code)
    };
    let judged = |listed: Option<u8>| {
        let budget = Budget::default();
        budget.trust.own_crls_first();
        budget.trust.other_keys_count();
        judge(&[listing("X", SIGNER, AT - 50, listed)], &budget)
    };
    // Also while other keys' CRLs are set aside for the file's own path, which
    // they are not where one of the issuer's own is usable.
    let budget = Budget::default();
    budget.trust.own_crls_first();
    let beside = [
        listing("X", CA, AT - 60, None),
        listing("X", SIGNER, AT - 50, Some(LEAF)),
    ];
    assert_eq!(judge(&beside, &budget), Err(ErrorCode::CertificateRevoked));
    assert_eq!(judged(Some(LEAF)), Err(ErrorCode::CertificateRevoked));
    // The certificate itself waits.
    assert_eq!(judged(None), Err(ErrorCode::RevocationUnknown));
}

/// CRL-068: a signer with a revoked path is reported as revoked, though
/// another path of its only lacks a status, whichever is tried first.
#[test]
fn a_crl_signer_revoked_on_one_path_and_unknown_on_another_is_reported_revoked() {
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let signer = Cert::ca("X", SIGNER, "P", 7);
    let revoked = numbered(Cert::ca("P", 7, "R", ROOT), 71);
    let unknown = numbered(Cert::ca("P", 7, "Q", 8), 72);
    let above = Cert::ca("Q", 8, "R", ROOT);
    let crls = [
        listing("X", SIGNER, AT - 50, None),
        listing("P", 7, AT - 50, None),
        listing("R", ROOT, AT - 10, Some(71)),
    ];
    let reason = |held: &[&Cert]| {
        let result = verified_among(held, &crls, &Budget::default());
        result.err().unwrap().details().get("reason").cloned()
    };
    for held in [
        [&issuer, &signer, &revoked, &unknown, &above],
        [&issuer, &signer, &unknown, &revoked, &above],
    ] {
        assert_eq!(reason(&held).unwrap(), "crl_signer_revoked");
    }
    assert_eq!(reason(&[&issuer, &signer, &unknown, &above]), None);
}

/// CRL-068: a CRL whose signer is revoked is not reported so where it is for
/// other certificates than the leaf, whoever signed it (CRL-013). One that has
/// expired is.
#[test]
fn a_revoked_signers_crl_for_other_certificates_is_not_reported() {
    let point = |uri: &[u8]| tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri)));
    let points = forge::seq(&[forge::seq(&[point(b"http://a/")])]);
    let points = forge::extension(&forge::id_ce(31), false, &points);
    let scoped = |scope: &[Vec<u8>], key| {
        let scope = extension("2.5.29.28", &forge::seq(scope));
        let scope = Extension {
            critical: true,
            ..scope
        };
        crl_under(&forge::name("X"), key, vec![naming(key), scope], |_| {})
    };
    let elsewhere = |key| scoped(&[point(b"http://b/")], key);
    let for_cas = |key| scoped(&[point(b"http://a/"), tlv(0x82, &[0xff])], key);
    let role_alone = |key| scoped(&[tlv(0x82, &[0xff])], key);
    let expired = |key| {
        crl("X", key, |tbs| {
            tbs.this_update = at(AT - 500);
            tbs.next_update = Some(at(AT - 100));
        })
    };
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let issuers = [
        decoded(&Cert::ca("X", CA, "R", ROOT)),
        decoded(&numbered(signer(), SIGNER)),
    ];
    let revoked = Some("crl_signer_revoked");
    let bare = || Cert::leaf("signer", LEAF, "X", CA);
    let pointed = || bare().with(points.clone());
    for (leaf, crls, code, reason) in [
        (
            pointed(),
            vec![elsewhere(SIGNER)],
            ErrorCode::RevocationUnknown,
            None,
        ),
        (
            pointed(),
            vec![for_cas(SIGNER)],
            ErrorCode::RevocationUnknown,
            None,
        ),
        // By its role alone (CRL-006), with or without a point.
        (
            pointed(),
            vec![role_alone(SIGNER)],
            ErrorCode::RevocationUnknown,
            None,
        ),
        (
            bare(),
            vec![role_alone(SIGNER)],
            ErrorCode::RevocationUnknown,
            None,
        ),
        // Refused, not set aside, where the certificate lists no point.
        (
            bare(),
            vec![elsewhere(SIGNER)],
            ErrorCode::InvalidCrl,
            revoked,
        ),
        (
            pointed(),
            vec![expired(CA), elsewhere(SIGNER)],
            ErrorCode::CrlExpired,
            None,
        ),
        (
            pointed(),
            vec![expired(CA), expired(SIGNER)],
            ErrorCode::InvalidCrl,
            revoked,
        ),
    ] {
        let root = listing("R", ROOT, AT - 10, Some(SIGNER));
        let crls: Vec<&[u8]> = crls.iter().chain([&root]).map(Vec::as_slice).collect();
        let error = searched(
            &store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls),
            &decoded(&leaf),
            &issuers,
            None,
            &Budget::default(),
        )
        .err()
        .unwrap();
        let reported = error
            .details()
            .get("reason")
            .and_then(|reason| reason.as_str());
        assert_eq!((error.code, reported), (code, reason));
    }
}

/// The signer of a listing older than the issuer's own CRL that decides is
/// looked for only beside a listing that counts, whose discount can turn on it
/// (TIME-015): else a file with more signers than LIMIT-011 tries would fail
/// for a listing that says nothing.
#[test]
fn an_older_listings_signer_is_looked_for_only_beside_one_that_counts() {
    // Of nine keys, each with the key identifier the CRL names.
    let signers: Vec<_> = (0..9)
        .map(|at| {
            let mut other = Cert::ca("X", 40 + at, "R", ROOT);
            other.extensions = signer().extensions;
            other
        })
        .collect();
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let mut certificates = vec![&issuer];
    certificates.extend(&signers);
    let older = listing("X", SIGNER, AT - 50, Some(LEAF));
    let judged = |own: Vec<u8>, signed_at: Option<u64>| {
        let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let held: Vec<_> = certificates.iter().map(|cert| decoded(cert)).collect();
        let root = listing("R", ROOT, AT - 60, None);
        let result = searched(
            &store(
                &Cert::ca("R", ROOT, "R", ROOT).der(),
                &[&own, &older, &root],
            ),
            &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
            &held,
            signed_at,
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    let clean = || listing("X", CA, AT - 5, None);
    assert_eq!(judged(clean(), None), Ok(()));
    assert_eq!(judged(clean(), Some(AT - 500)), Ok(()));
    // Nor beside one that does count, where there is no signing time to
    // discount it at.
    let own = listing("X", CA, AT - 5, Some(LEAF));
    assert_eq!(judged(own, None), Err(ErrorCode::CertificateRevoked));
}

/// A CRL signer's path ends at the root the certificate's path ends at, so
/// PATH-013 and PATH-014 judge that root once: a CRL of another key makes no
/// file verify whose root has an extension that does not decode or is there
/// twice.
#[test]
fn a_crl_signer_under_a_root_that_does_not_decode_or_repeats_changes_nothing() {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let judged = |root: Cert| {
        let crls = [
            listing("X", SIGNER, AT - 50, None),
            listing("R", ROOT, AT - 60, None),
        ];
        let result = searched(
            &store(&root.der(), &[&crls[0], &crls[1]]),
            &decoded(&Cert::leaf("signer", LEAF, "X", CA)),
            &[decoded(&Cert::ca("X", CA, "R", ROOT)), decoded(&signer())],
            None,
            &Budget::default(),
        );
        result.map(|_| ())
    };
    assert!(judged(Cert::ca("R", ROOT, "R", ROOT)).is_ok());
    // An authorityKeyIdentifier that is no sequence.
    let damaged = forge::extension(&forge::id_ce(35), false, &[0x05, 0x00]);
    let unfamiliar = forge::extension(&[0x2a, 3, 4, 5], false, &[0x05, 0x00]);
    let root = |added: &[&Vec<u8>]| {
        let mut root = Cert::ca("R", ROOT, "R", ROOT);
        let extensions = root.extensions.as_mut().unwrap();
        extensions.truncate(1);
        extensions.extend(added.iter().map(|extension| extension.to_vec()));
        root
    };
    assert!(judged(root(&[&unfamiliar])).is_ok());
    for (added, reason) in [
        (&[&damaged][..], "malformed_extension"),
        (&[&unfamiliar, &unfamiliar], "repeated_extension"),
    ] {
        let error = judged(root(added)).unwrap_err();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
        assert_eq!(error.details()["reason"], reason);
    }
    // LIMIT-013: an id of more than 64 octets, by its length and SHA-256.
    let id = [0x2a; crate::quoted::SHORT + 1];
    let long = forge::extension(&id, false, &[0x05, 0x00]);
    assert!(judged(root(&[&long])).is_ok());
    let error = judged(root(&[&long, &long])).unwrap_err();
    let measured = serde_json::json!({"length": id.len(), "sha256": sha256(&id)});
    assert_eq!(error.details()["extension"], measured);
    let words = format!("(65 octets of SHA-256 {}) occurs more", sha256(&id));
    assert!(error.message.contains(&words), "{}", error.message);
}

/// A certificate named as a CRL signer that nobody certified: of the key `key`
/// and the key identifier of `named`, with a serial number no other has.
fn named_as(subject: &str, key: u8, named: u8, number: u16) -> Cert {
    let mut cert = Cert::ca(subject, key, "nobody", 91);
    cert.serial = tlv(0x02, &[&[1][..], &number.to_be_bytes()].concat());
    cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(named);
    cert
}

/// What one search reads as [`counts::crl_signer_work`] gives it: `named`
/// certificates of the leaf's own key, which 7 CRLs that list it name, beside
/// `paths` paths of which only the last ends well.
fn own_keys_work(named: u16, paths: u8) -> [usize; 2] {
    let leaf = Cert::leaf("signer", LEAF, "X", CA);
    let issuer = |n: u8| numbered(Cert::ca("X", CA, "R", ROOT), 100 + n);
    let own = (0..named).map(|n| named_as("X", LEAF, 90, n));
    let certificates: Vec<_> = core::iter::once(leaf.clone())
        .chain((0..paths).map(issuer))
        .chain(own)
        .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap())
        .collect();
    let mut crls: Vec<_> = (0..7)
        .map(|n| listing("X", 90, AT - 50 - n, Some(LEAF)))
        .collect();
    crls.push(listing("X", CA, AT - 100, None));
    crls.push(crl("R", ROOT, |tbs| {
        let revoked = |n: u8| RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                x509_cert::serial_number::SerialNumber::from(100 + n),
            ),
            ..leaf_listed(AT - 90, 1).remove(0)
        };
        let revoked: Vec<_> = (0..paths - 1).map(revoked).collect();
        tbs.revoked_certificates = (paths > 1).then_some(revoked);
    }));
    let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
    let store = store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls);
    counts::crl_signer_work();
    searched(
        &store,
        &DecodedCertificate::decode(&leaf.der()).unwrap(),
        &certificates,
        None,
        &Budget::default(),
    )
    .unwrap();
    counts::crl_signer_work()
}

/// The key of each embedded certificate that may sign CRLs is read once in a
/// search: the named ones, the issuers and the leaf, which has no KeyUsage. Each
/// path and CRL then reads one, the first of the leaf's own key it keeps
/// (LIMIT-T072).
#[test]
fn a_named_certificates_key_is_read_once_in_a_search() {
    for (named, paths) in [(40, 5), (40, 1), (1, 5)] {
        let [keys, _] = own_keys_work(named, paths);
        let (named, paths) = (usize::from(named), usize::from(paths));
        assert_eq!(keys, (named + paths + 1) + 7 * paths, "{named} {paths}");
    }
}

/// Certificates of the leaf's own key are of one key however each writes it, so
/// an ask reads one key for them all and one for the signer's (LIMIT-T072).
#[test]
fn the_own_key_is_read_once_however_it_is_written() {
    let own = |n: u16| {
        let mut cert = named_as("X", LEAF, SIGNER, n);
        if n % 2 == 1 {
            cert.spki = compressed(LEAF);
        }
        cert
    };
    let held: Vec<_> = (0..40).map(own).chain([signer()]).collect();
    let held: Vec<&Cert> = held.iter().collect();
    counts::crl_signer_work();
    verified(&held, &[crl("X", SIGNER, |_| {})], None).unwrap();
    let [keys, _] = counts::crl_signer_work();
    // The 40, the signer and the issuer are read to number them.
    assert_eq!(keys, 42 + 2);
}

/// No embedded certificate is looked for to be a CRL signer: what a search
/// looks at are those of its paths, and each once for the accepted path, whose
/// octets are a copy (LIMIT-T072).
#[test]
fn a_crl_signer_is_not_looked_for_among_the_embedded_certificates() {
    // The leaf and the issuer, for the path and again for its report.
    for named in [1, 40, 80] {
        let [_, looks] = own_keys_work(named, 1);
        assert_eq!(looks, usize::from(named) + 4, "{named}");
    }
}

/// Certificates of the leaf's own key between those of others take no try and
/// hide none: the others are tried one by one in the order the file holds
/// them, so the signer is the eighth, or the ninth and refused (LIMIT-011). Of
/// two certificates of one key together, the second is used when nobody
/// certified the first.
#[test]
fn signers_of_keys_in_turn_are_tried_in_the_files_order() {
    let crls = [crl("X", SIGNER, |_| {})];
    let own = |n: u16| named_as("X", LEAF, SIGNER, 100 + n);
    let judged = |others: u16| {
        let mut held = vec![own(0), own(1)];
        for n in 0..others {
            // Pairs of one key, together or apart.
            held.push(named_as("X", 20 + n as u8 / 2, SIGNER, 200 + n));
            if n % 3 == 0 {
                held.push(own(2 + n));
            }
        }
        held.push(signer());
        held.push(own(50));
        let held: Vec<&Cert> = held.iter().collect();
        verified(&held, &crls, None)
    };
    judged(7).unwrap();
    let error = judged(8).unwrap_err();
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.details()["resource"], "crl_signers");
    let nobodys = named_as("X", SIGNER, SIGNER, 300);
    verified(&[&own(0), &nobodys, &signer(), &own(1)], &crls, None).unwrap();
    // Alone, the ones of its own key leave the leaf without a status.
    let error = verified(&[&own(0), &own(1)], &crls, None).unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
}

/// A certificate whose KeyUsage omits cRLSign or does not decode is no CRL
/// signer and takes no try: the signer behind it is still the eighth. One
/// whose key is no key may sign as far as its certificate says, and takes one
/// (LIMIT-011).
#[test]
fn a_certificate_that_may_not_sign_crls_takes_no_try() {
    let crls = [crl("X", SIGNER, |_| {})];
    let judged = |beside: Cert| {
        let mut held = vec![beside];
        held.extend((0..7).map(|n| named_as("X", 20 + n, SIGNER, 200 + u16::from(n))));
        held.push(signer());
        let held: Vec<&Cert> = held.iter().collect();
        let result = verified(&held, &crls, None);
        result
            .map(|_| ())
            .map_err(|error| error.details()["resource"].clone())
    };
    let named = || named_as("X", 40, SIGNER, 300);
    let usage = |value: &[u8]| forge::extension(&forge::id_ce(15), true, value);
    // keyCertSign and cRLSign, then keyCertSign alone, then no BIT STRING.
    let refused = Err("crl_signers".into());
    assert_eq!(judged(named().with(usage(&[3, 2, 1, 0b110]))), refused);
    assert_eq!(judged(named().with(usage(&[3, 2, 1, 0b100]))), Ok(()));
    assert_eq!(judged(named().with(usage(&[4, 1, 0]))), Ok(()));
    let mut no_key = named();
    let algorithm = forge::seq(&[
        tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),
        tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]),
    ]);
    no_key.spki = forge::seq(&[algorithm, tlv(0x03, &[0, 4, 1])]);
    assert_eq!(judged(no_key), refused);
}

/// On a CRL signer's own path a certificate of another key is found behind any
/// number of the signer's own, whose keys no CRL reads again: its CRLs, which
/// list the signer, leave it signing nothing. Without it they say nothing.
#[test]
fn a_signer_behind_the_own_key_is_named_on_a_crl_signers_path() {
    let issuer = Cert::ca("X", CA, "R", ROOT);
    let own: Vec<_> = (0..40).map(|n| named_as("R", SIGNER, 6, n)).collect();
    let other = numbered(Cert::ca("R", 6, "R", ROOT), 60);
    let mut crls = vec![listing("X", SIGNER, AT - 50, None)];
    crls.extend((0..3).map(|n| listing("R", 6, AT - 10 - n, Some(SIGNER))));
    let signer = signer();
    let mut held = vec![&issuer, &signer];
    held.extend(&own);
    counts::crl_signer_work();
    verified_among(&held, &crls, &Budget::default()).unwrap();
    // Every certificate's, the signer's for the leaf, and one of the
    // signer's own key for each of the three CRLs.
    assert_eq!(counts::crl_signer_work()[0], 42 + 1 + 3);
    held.push(&other);
    let error = verified_among(&held, &crls, &Budget::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
    assert_eq!(counts::crl_signer_work()[0], 43 + 1 + 2 * 3);
}

/// LIMIT-T074: one path search and the searches for the paths of the CRL
/// signers it tries, eight at the most, read each candidate once between them.
/// Everything here is issued below the root, so that each of the nine needs
/// the candidates. All of them read, and none is read otherwise by webpki,
/// whose prediction would read them once more.
#[cfg(feature = "std")]
#[test]
fn a_path_search_and_its_crl_signers_read_each_candidate_once() {
    use crate::trust::rssig_path::READ;
    const ABOVE: u8 = 5;
    let mut held = vec![
        Cert::ca("X", CA, "P", ABOVE),
        Cert::ca("P", ABOVE, "R", ROOT),
    ];
    held.extend((20..28).map(|key| Cert::ca("X", key, "P", ABOVE)));
    let crls: Vec<_> = (20..28)
        .map(|key| crl("X", key, |_| {}))
        .chain([crl("P", ABOVE, |_| {})])
        .collect();
    let budget = Budget::default();
    let before = READ.get();
    verified_among(&held.iter().collect::<Vec<_>>(), &crls, &budget).unwrap();
    assert_eq!(budget.tally.searches.get(), 9);
    assert_eq!(READ.get() - before, held.len());
}
