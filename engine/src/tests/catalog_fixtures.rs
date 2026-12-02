//! Inputs of no supported format: a security-catalog-shaped SignedData, the
//! same trust list with a root-list usage, and a MOF-shaped text file. All
//! are rejected as `unsupported_format`; only the catalog is named.
use super::*;

/// szOID_CTL (1.3.6.1.4.1.311.10.1), the eContentType of a security catalog.
pub(super) const CTL: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 10, 1];

pub(super) fn write(out: &mut Generated) {
    // A minimal CertificateTrustList: subjectUsage szOID_CATALOG_LIST, a list
    // identifier, thisUpdate and subjectAlgorithm szOID_CATALOG_LIST_MEMBER,
    // with no members. Signed by the test publisher over the content body,
    // as an Authenticode signer does; rssig does not verify it (CAT-T001).
    // The root-list counterpart differs only in its usage,
    // szOID_ROOT_LIST_SIGNER (1.3.6.1.4.1.311.10.3.9), as in authroot.stl.
    for (name, usage) in [
        (
            "unsupported-format-catalog.cat",
            &[43, 6, 1, 4, 1, 130, 55, 12, 1, 1][..],
        ),
        (
            "unsupported-format-root-list.stl",
            &[43, 6, 1, 4, 1, 130, 55, 10, 3, 9][..],
        ),
    ] {
        let ctl = seq(&[
            seq(&[oid(usage)]),
            tlv(4, b"rssig test catalog"),
            tlv(0x17, b"270115080000Z"),
            seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 12, 1, 2]), vec![5, 0]]),
        ]);
        let si = signer_info(
            identity(),
            der::one(&ctl, 0x30).unwrap().body,
            Some(CTL),
            vec![],
            vec![],
        );
        out.put(name, signed_data(identity(), ctl, CTL, si));
    }
    out.put(
        "unsupported-format.mof",
        "#pragma namespace(\"\\\\\\\\.\\\\root\\\\cimv2\")\r\n\
         instance of __Namespace\r\n{\r\n    Name = \"rssig_test\";\r\n};\r\n",
    );
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_catalog_fixtures() {
    regenerate("catalog_fixtures::write");
}
