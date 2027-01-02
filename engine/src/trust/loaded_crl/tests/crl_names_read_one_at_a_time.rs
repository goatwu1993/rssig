//! LIMIT-T054: the names of a CRL's issuingDistributionPoint and
//! authorityKeyIdentifier are decoded one at a time. What the rows (d) of `held_memory_figures` measure, these count.
use super::crl_scopes_read_once::{crl_under, full_name, point};
#[cfg(feature = "verify")]
use crate::set_order::check;
use crate::set_order::elements;
use crate::trust::loaded_crl::*;
use crate::trust::path_forge::{self as forge, tlv};
use crate::x509_model::Extension;
use alloc::{vec, vec::Vec};

/// `CN=` with these octets, as an RDN's contents.
fn attribute(value: &[u8]) -> Vec<u8> {
    let cn = [&[6, 3, 0x55, 4, 3][..], &tlv(0x0c, value)].concat();
    tlv(0x30, &cn)
}

/// A directoryName of that name.
fn directory(value: &[u8]) -> Vec<u8> {
    tlv(0xa4, &tlv(0x30, &tlv(0x31, &attribute(value))))
}

/// Each name of a point is decoded twice, to judge the whole value and to be
/// kept, and dropped before the next is; one of a key once, as its octets are kept.
#[test]
fn a_crl_holds_one_decoded_name_at_a_time() {
    const N: usize = 300;
    let numbered = |of: fn(&[u8]) -> Vec<u8>| -> Vec<Vec<u8>> {
        (0..N)
            .map(|n| of(alloc::format!("{n}").as_bytes()))
            .collect()
    };
    // A directoryName's one RDN is held beside it, while it is judged.
    for (names, depth, read, of_key) in [
        (numbered(|name| tlv(0x86, name)), 1, 2 * N, N),
        (numbered(directory), 2, 3 * N, 2 * N),
    ] {
        let value = tlv(0x30, &[full_name(&names), vec![0x81, 1, 0xff]].concat());
        let crl = crl_under(&forge::name("X"), 3, vec![point(&value)], |_| {});
        let crl = LoadedCrl::load(&crl).unwrap();
        elements::take();
        let IssuingPoint::Read {
            only_user_certs: true,
            only_ca_certs: false,
            named: Some(named),
            indirect: false,
        } = &crl.scope().point
        else {
            panic!("the point is read")
        };
        assert_eq!((named.len(), named.written), (N, false));
        assert_eq!(elements::take(), (depth, read));

        let serial = vec![0x82, 1, 7];
        let value = [tlv(0x80, b"key"), tlv(0xa1, &names.concat()), serial].concat();
        let authority = Extension {
            extn_id: AuthorityKeyIdentifier::OID.into(),
            ..point(&tlv(0x30, &value))
        };
        let crl = crl_under(&forge::name("X"), 3, vec![authority], |_| {});
        elements::take();
        let crl = LoadedCrl::load(&crl).unwrap();
        assert_eq!(elements::take(), (depth, of_key));
        assert_eq!(crl.authority_key, Ok(Some(b"key".to_vec())));
        let named = crl.authority_cert.as_ref().unwrap();
        assert_eq!(named.serial.as_deref(), Some(&[7][..]));
        // The directoryNames alone.
        let directories = if depth == 2 { N } else { 0 };
        assert_eq!(named.issuers.len(), directories);
    }
}

/// The names read so, and the fields beside them, are those of the value decoded
/// whole, and so is the error: `check` compares the two. A field out of order
/// or repeated, which `der` passes over (CRL-067), is where the two could
/// find another field.
#[cfg(feature = "verify")]
#[test]
fn names_read_one_at_a_time_are_those_of_the_whole_value() {
    let names = [tlv(0x86, b"http://a/"), directory(b"a"), tlv(0x82, b"b")].concat();
    let other = tlv(0x86, b"http://other/");
    let two = [attribute(b"b"), attribute(b"a")].concat();
    let named = |names: &[u8]| tlv(0xa0, &tlv(0xa0, names));
    let fields = [
        named(&names),
        named(&other),
        named(&[]),
        // One that x509-cert does not decode, and one cut short.
        named(&[&names[..], &[0xa3, 2, 5, 0]].concat()),
        named(&[&names[..], &[0x86]].concat()),
        // Relative names: of two attributes out of order, and of none.
        tlv(0xa0, &tlv(0xa1, &two)),
        tlv(0xa0, &tlv(0xa1, &[])),
        // Names that are no Unicode text, which a point is not read for and an
        // authorityKeyIdentifier is (CRL-013, CRL-044).
        named(&[&names[..], &directory(b"\xff")].concat()),
        tlv(0xa0, &tlv(0xa1, &attribute(b"\xff"))),
        tlv(0xa1, &directory(b"\xff")),
        // Another choice, two choices, none, and a field not marked constructed.
        tlv(0xa0, &tlv(0xa2, &names)),
        tlv(0xa0, &[tlv(0xa0, &names), tlv(0xa0, &other)].concat()),
        tlv(0xa0, &[]),
        tlv(0x80, &tlv(0xa0, &names)),
        // An authorityKeyIdentifier's, and the flags.
        tlv(0x80, b"key"),
        tlv(0xa1, &names),
        tlv(0xa1, &other),
        tlv(0xa1, &two),
        vec![0x82, 1, 7],
        vec![0x81, 1, 0xff],
        vec![0x82, 1, 0xff],
        vec![0x83, 2, 6, 0x40],
        vec![0x84, 1, 0xff],
        vec![0x85, 1, 0],
        vec![5, 0],
        vec![],
    ];
    for a in &fields {
        for b in &fields {
            for c in &fields {
                let value = [&a[..], b, c].concat();
                check(&tlv(0x30, &value)).unwrap();
            }
        }
    }
}
