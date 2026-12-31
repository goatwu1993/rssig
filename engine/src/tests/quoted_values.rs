//! LIMIT-013: each place where an error quotes the file writes the value in
//! full at its length and gives the length and SHA-256 one octet past it. The
//! files are built here, with public test-only keys, and never run.
use super::{
    appx_fixtures::{BM, CT, Part, block_map, part, parts},
    failure_certificates::{Party, signed_over, stamped, token_of},
    *,
};
use crate::{
    domain::{ErrorCode, VerificationError},
    format::Format,
    quoted::{SHORT, WRITTEN},
    verify::{budget::Budget, verify_inner_budget},
};
use serde_json::{Value, json};

fn measured(octets: &[u8]) -> Value {
    let sha256 = crate::domain::hex(&crypto::Hash::Sha256.digest(octets));
    json!({"length": octets.len(), "sha256": sha256})
}

/// The error of `file`, whose integrity alone is judged.
fn failure(file: &[u8], format: Format) -> VerificationError {
    let options = opts(None, false);
    let error = verify_inner_budget(file, &options, format, &Budget::default()).unwrap_err();
    VerificationError::from_internal(error, ErrorCode::InternalError, crate::domain::Stage::Cms)
}

/// Holds the member at `pointer` of the error `fails` gives of `octets` of a
/// value to `most`: in full as `written` says, then measured.
fn check(
    pointer: &str,
    code: ErrorCode,
    most: usize,
    value: &dyn Fn(usize) -> Vec<u8>,
    written: &dyn Fn(&[u8]) -> String,
    fails: &dyn Fn(&[u8]) -> VerificationError,
) {
    for octets in [most, most + 1] {
        let value = value(octets);
        assert_eq!(value.len(), octets, "{pointer}");
        let error = fails(&value);
        assert_eq!(error.code, code, "{pointer}: {}", error.message);
        let details = serde_json::to_value(error.details()).unwrap();
        let expected = if octets == most {
            written(&value).into()
        } else {
            measured(&value)
        };
        assert_eq!(details.pointer(pointer), Some(&expected), "{pointer}");
    }
}

fn sevens(octets: usize) -> Vec<u8> {
    vec![7; octets]
}

fn hex(octets: &[u8]) -> String {
    crate::domain::hex(octets)
}

fn text(octets: &[u8]) -> String {
    String::from_utf8(octets.to_vec()).unwrap()
}

fn pe(signature: &[u8]) -> VerificationError {
    failure(&attach(base_pe(true), signature, true), Format::Pe)
}

/// A PE whose RFC 3161 token has `algorithm`, `digest` or that of what it
/// stamps, and `tsa` after its time.
fn stamped_pe(algorithm: Vec<u8>, digest: Option<&[u8]>, tsa: Vec<u8>) -> VerificationError {
    let id = tsa_identity();
    let held = vec![id.cert.to_der().unwrap()];
    let party = Party { id, held };
    let stamp = |value: &[u8]| {
        let own = crypto::Hash::Sha256.digest(value);
        let info = seq(&[
            vec![2, 1, 1],
            oid(&[42, 3, 4]),
            seq(&[algorithm, tlv(4, digest.unwrap_or(&own))]),
            vec![2, 1, 1],
            tlv(0x18, b"20270115080000Z"),
            tsa,
        ]);
        token_of(&party, &info)
    };
    let signer = identity().cert.to_der().unwrap();
    pe(&stamped(identity(), &[signer], stamp, vec![]))
}

#[test]
fn a_signed_digest_is_measured_past_the_longest_digest() {
    use ErrorCode::*;
    let held = [identity().cert.to_der().unwrap()];
    let content = || image_content(&base_pe(true), true, None);
    check(
        "/expected",
        ContentDigestMismatch,
        SHORT,
        &sevens,
        &hex,
        &|digest| {
            let info = signer_info_of(identity(), digest, Some(cms::INDIRECT), vec![], vec![]);
            pe(&signed_data(identity(), content(), cms::INDIRECT, info))
        },
    );
    check(
        "/digest/expected",
        ImageDigestMismatch,
        SHORT,
        &sevens,
        &hex,
        &|digest| {
            let content = content();
            let kind = der::one(&content, 0x30).unwrap().children().unwrap()[0].full;
            let content = seq(&[kind.to_vec(), seq(&[sha256_alg(), tlv(4, digest)])]);
            pe(&signed_over(identity(), content, &held, vec![]))
        },
    );
    check(
        "/expected",
        TimestampImprintMismatch,
        SHORT,
        &sevens,
        &hex,
        &|digest| stamped_pe(sha256_alg(), Some(digest), vec![]),
    );
}

#[test]
fn a_list_of_page_hashes_is_measured() {
    let held = [identity().cert.to_der().unwrap()];
    let fails = |pages: &[u8]| {
        let content = image_content(&base_pe(true), true, Some(pages.to_vec()));
        pe(&signed_over(identity(), content, &held, vec![]))
    };
    let code = ErrorCode::PageHashMismatch;
    check(
        "/page_hashes/expected",
        code,
        WRITTEN,
        &sevens,
        &hex,
        &fails,
    );
}

/// The octets of an OID, 1.2 and arcs of 1.
fn arcs(octets: usize) -> Vec<u8> {
    [&[42][..], &vec![1; octets - 1]].concat()
}

#[test]
fn an_unsupported_algorithm_is_measured_and_then_has_no_dotted_oid() {
    let fails = |id: &[u8]| stamped_pe(seq(&[oid(id), vec![5, 0]]), None, vec![]);
    let code = ErrorCode::UnsupportedAlgorithm;
    check("/oid_value_hex", code, SHORT, &arcs, &hex, &fails);
    let dotted = format!("1.2{}", ".1".repeat(SHORT - 1));
    assert_eq!(fails(&arcs(SHORT)).details()["oid"], dotted);
    assert!(!fails(&arcs(SHORT + 1)).details().contains_key("oid"));
}

#[test]
fn a_tsa_name_is_measured() {
    // A dNSName, its tag and a length of three octets.
    let name = |octets: usize| tlv(0x82, &vec![b'x'; octets - 4]);
    let fails = |name: &[u8]| stamped_pe(sha256_alg(), None, tlv(0xa0, name));
    let code = ErrorCode::InvalidTimestamp;
    check("/tsa_name", code, WRITTEN, &name, &hex, &fails);
}

fn rdp(text: &str) -> VerificationError {
    crate::parse::Rdp::parse(text.as_bytes())
        .unwrap_err()
        .into()
}

#[test]
fn an_rdp_scope_entry_is_measured() {
    let fails = |name: &[u8]| {
        rdp(&format!(
            "full address:s:h\nsignscope:s:{}\nsignature:s:AAAA",
            text(name)
        ))
    };
    let code = ErrorCode::UnsupportedRdpScope;
    check(
        "/scope",
        code,
        WRITTEN,
        &|octets| vec![b'x'; octets],
        &text,
        &fails,
    );
}

/// `parts` with their block map made again and changed by `edit`, signed.
fn package(mut parts: Vec<Part>, edit: &dyn Fn(String) -> String) -> Vec<u8> {
    let map = edit(block_map(&parts, crypto::Hash::Sha256, false));
    *parts.iter_mut().find(|one| one.name == BM).unwrap() = part(BM, map.as_bytes(), true);
    let sign = |content| signed_with(crypto::Hash::Sha256, content);
    bundle_report_figures::finish(parts, false, &sign).0
}

fn plain() -> Vec<Part> {
    parts("", crypto::Hash::Sha256)
}

/// The name of a file or package of `octets` octets.
fn file_name(end: &'static str) -> impl Fn(usize) -> Vec<u8> {
    move |octets| format!("{}{end}", "x".repeat(octets - end.len())).into_bytes()
}

#[test]
fn a_manifests_publisher_is_measured() {
    let own = "CN=rssig test publisher";
    let publisher = |octets: usize| {
        let start = "CN=a, OU=";
        format!("{start}{}", "x".repeat(octets - start.len())).into_bytes()
    };
    let fails = |publisher: &[u8]| {
        let mut parts = plain();
        let manifest = text(&parts[1].data).replace(own, &text(publisher));
        parts[1] = part(&parts[1].name, manifest.as_bytes(), false);
        failure(&package(parts, &|map| map), Format::Appx)
    };
    let code = ErrorCode::AppxPublisherMismatch;
    check("/publisher", code, WRITTEN, &publisher, &text, &fails);
}

#[test]
fn a_package_file_is_measured() {
    let fails = |name: &[u8]| {
        let mut parts = plain();
        parts[0] = part(&text(name), b"test", false);
        let right = base64(&crypto::Hash::Sha256.digest(b"test"));
        let wrong = base64(&crypto::Hash::Sha256.digest(b"other"));
        let file = package(parts, &|map| map.replace(&right, &wrong));
        failure(&file, Format::Appx)
    };
    let code = ErrorCode::BlockHashMismatch;
    let name = file_name(".bin");
    check("/file", code, WRITTEN, &name, &text, &fails);
}

fn base64(octets: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    Base64::encode_string(octets)
}

/// A bundle of `child` under `name`.
fn bundle(child: &[u8], name: &[u8]) -> Vec<u8> {
    let sign = |content| signed_with(crypto::Hash::Sha256, content);
    let names = std::iter::once(text(name));
    bundle_report_figures::named_bundle_of(child, names, "", "", &sign).0
}

#[test]
fn a_bundles_package_is_measured() {
    let name = file_name(".appx");
    // The member is signed over other octets than its own.
    let mut child = package(plain(), &|map| map);
    child[38] ^= 1;
    let fails = |name: &[u8]| failure(&bundle(&child, name), Format::Appx);
    let code = failure(&child, Format::Appx).code;
    check("/bundle_package", code, WRITTEN, &name, &text, &fails);
    // The member is itself a bundle.
    let inner = bundle(&package(plain(), &|map| map), b"p.appx");
    let fails = |name: &[u8]| failure(&bundle(&inner, name), Format::Appx);
    let code = ErrorCode::UnsupportedAppx;
    check("/file_name", code, WRITTEN, &name, &text, &fails);
}

/// A member that is good by itself, and refused for what the bundle says.
#[test]
fn a_package_the_bundle_does_not_agree_with_is_measured() {
    use crate::parse::appx::zip::MAX_TOTAL;
    let name = file_name(".appx");
    let good = package(plain(), &|map| map);
    // What the member and the bundle declare passes the limit of one ZIP.
    let large = appx_fixtures::declaring(&good, MAX_TOTAL);
    let fails = |name: &[u8]| {
        let error = failure(&bundle(&large, name), Format::Appx);
        assert!(error.message.contains("total uncompressed size limit"));
        error
    };
    let code = ErrorCode::InvalidAppx;
    check("/bundle_package", code, WRITTEN, &name, &text, &fails);
    // The bundle's manifest gives the member another version.
    let mut parts = plain();
    let manifest = text(&parts[1].data).replace("\"1.0.0.0\"", "\"2.0.0.0\"");
    parts[1] = part(&parts[1].name, manifest.as_bytes(), false);
    let newer = package(parts, &|map| map);
    let fails = |name: &[u8]| {
        let error = failure(&bundle(&newer, name), Format::Appx);
        assert!(error.message.contains("identity differs"));
        error
    };
    check("/bundle_package", code, WRITTEN, &name, &text, &fails);
    // Another certificate signs the bundle.
    let other = signature_policy::other_signer();
    let held = [other.cert.to_der().unwrap()];
    let sign = |content| signed_over(other, content, &held, vec![]);
    let fails = |name: &[u8]| {
        let names = std::iter::once(text(name));
        let file = bundle_report_figures::named_bundle_of(&good, names, "", "", &sign).0;
        failure(&file, Format::Appx)
    };
    let code = ErrorCode::AppxPublisherMismatch;
    check("/file_name", code, WRITTEN, &name, &text, &fails);
}

/// `file` with each `from` in it as `to`, of the same length.
fn replaced(file: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let mut file = file.to_vec();
    let mut found = 0;
    for at in 0..file.len() - from.len() {
        if file[at..].starts_with(from) {
            file[at..at + to.len()].copy_from_slice(to);
            found += 1;
        }
    }
    assert!(found > 0);
    file
}

/// Every other error that holds a name of the file holds it in its message,
/// which `detail` and the causes repeat.
#[test]
fn a_name_in_a_message_is_measured() {
    let zip = |parts: &[Part]| -> VerificationError {
        let sign = |content| signed_with(crypto::Hash::Sha256, content);
        let file = bundle_report_figures::finish(parts.to_vec(), false, &sign).0;
        failure(&file, Format::Appx)
    };
    let xml = |start: &str, end: &str, name: &str| {
        let mut parts = plain();
        parts[1] = part(
            &parts[1].name,
            format!("{start}{name}{end}").as_bytes(),
            true,
        );
        zip(&parts)
    };
    type Fails<'a> = Box<dyn Fn(&str) -> VerificationError + 'a>;
    let sites: [(&str, Fails<'_>); 10] = [
        (
            "duplicate RDP setting: ",
            Box::new(|name| rdp(&format!("{name}:s:a\n{name}:s:b"))),
        ),
        (
            "unsupported XML attribute: ",
            Box::new(|name| {
                let mut parts = plain();
                let types = parts.iter_mut().find(|one| one.name == CT).unwrap();
                let text =
                    text(&types.data).replacen("<Default ", &format!("<Default {name}='' "), 1);
                *types = part(CT, text.as_bytes(), true);
                zip(&parts)
            }),
        ),
        (
            "incorrect package footprint content type: ",
            Box::new(|name| {
                let child = package(plain(), &|map| map);
                let sign = |content| signed_with(crypto::Hash::Sha256, content);
                let names = std::iter::once(name.to_owned());
                let (file, _) =
                    bundle_report_figures::named_bundle_of(&child, names, "", "", &sign);
                let types = crate::parse::Appx::parse(&file).unwrap();
                let types = types.parts().find(|one| one.name() == CT).unwrap();
                let types = types.read(1 << 20).unwrap();
                let wrong = text(&types).replace("ms-appx\"", "ms-appy\"");
                let crc = |octets: &[u8]| crc32fast::hash(octets).to_le_bytes();
                let file = replaced(&file, &types, wrong.as_bytes());
                let file = replaced(&file, &crc(&types), &crc(wrong.as_bytes()));
                let appx = crate::parse::Appx::parse(&file).unwrap();
                appx.content_types().unwrap_err().into()
            }),
        ),
        (
            "ZIP CRC mismatch: ",
            Box::new(|name| {
                let mut parts = plain();
                parts[0] = part(name, b"test", false);
                let mut file = package(parts, &|map| map);
                file[30 + name.len()] ^= 1;
                let appx = crate::parse::Appx::parse(&file).unwrap();
                let one = appx.parts().find(|one| one.name() == name).unwrap();
                one.read(4).unwrap_err().into()
            }),
        ),
        (
            "ZIP entry exceeds size limit: ",
            Box::new(|name| {
                let mut parts = plain();
                parts[0] = part(name, b"test", false);
                let file = package(parts, &|map| map);
                let appx = crate::parse::Appx::parse(&file).unwrap();
                let one = appx.parts().find(|one| one.name() == name).unwrap();
                one.read(3).unwrap_err().into()
            }),
        ),
        (
            "namespace '",
            Box::new(|name| xml(&format!("<r xmlns:{name}='u' xmlns:"), "='v'/>", name)),
        ),
        (
            "an unknown namespace prefix '",
            Box::new(|name| xml("<", ":r/>", name)),
        ),
        ("expected '", Box::new(|name| xml("<r></", ">", name))),
        (
            "unknown entity reference '",
            Box::new(|name| xml("<r>&", ";</r>", name)),
        ),
        (
            "attribute '",
            Box::new(|name| xml(&format!("<r {name}='' "), "=''/>", name)),
        ),
    ];
    for (start, fails) in &sites {
        for octets in [WRITTEN, WRITTEN + 1] {
            // Only a package's name is quoted for its content type.
            let end = if start.starts_with("incorrect") {
                ".appx"
            } else {
                ""
            };
            let name = text(&file_name(end)(octets));
            let error = serde_json::to_value(fails(&name)).unwrap();
            let sha256 = crate::domain::hex(&crypto::Hash::Sha256.digest(name.as_bytes()));
            let message = error["message"].as_str().unwrap();
            assert!(message.contains(start), "{start}: {message}");
            let whole = octets == WRITTEN;
            assert_eq!(error.to_string().contains(&name), whole, "{start}");
            let measured = format!("({octets} octets of SHA-256 {sha256})");
            assert_eq!(message.contains(&measured), !whole, "{start}: {message}");
        }
    }
}

/// Each part of a package with a role is refused with the content type of
/// another, and a package's name asks for none outside a bundle.
#[test]
fn a_part_with_a_role_has_the_content_type_of_the_role() {
    let judged = |types: &dyn Fn(String) -> String, extra: Option<&str>| {
        let mut parts = appx_fixtures::parts("catalog", crypto::Hash::Sha256);
        if let Some(name) = extra {
            parts[0] = part(name, b"test", false);
        }
        let own = parts.iter_mut().find(|one| one.name == CT).unwrap();
        *own = part(CT, types(text(&own.data)).as_bytes(), true);
        let file = package(parts, &|map| map);
        let appx = crate::parse::Appx::parse(&file).unwrap();
        appx.content_types()
            .map_err(|error| VerificationError::from(error).message)
    };
    assert_eq!(judged(&|types| types, None), Ok(()));
    for (kind, name) in [
        ("ms-appx.manifest+xml", "AppxManifest.xml"),
        ("ms-appx.blockmap+xml", BM),
        ("ms-appx.signature", "AppxSignature.p7x"),
        ("ms-pkiseccat", "AppxMetadata/CodeIntegrity.cat"),
    ] {
        let error = judged(&|types| types.replace(kind, "other"), None).unwrap_err();
        let expected = format!("incorrect package footprint content type: {name}");
        assert!(error.contains(&expected), "{error}");
    }
    let types = |types: String| types.replace("\"bin\"", "\"appx\"");
    assert_eq!(judged(&types, Some("inner.appx")), Ok(()));
}
