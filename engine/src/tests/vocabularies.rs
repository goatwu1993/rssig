//! LIB-T016: every closed string vocabulary a report writes is a Rust enum,
//! and the strings it writes are the ones `docs/compatibility.md` lists under
//! "Vocabulary values". Each enum is listed by an exhaustive `match`, so a new
//! variant fails to compile here until it is listed and documented.
use crate::domain::*;
use serde::Serialize;

/// The values the document lists for `vocabulary`, in its order.
fn documented(vocabulary: &str) -> Vec<String> {
    let document = include_str!("../../../docs/compatibility.md");
    let section = document
        .split("### Vocabulary values")
        .nth(1)
        .expect("the document has a `Vocabulary values` section");
    let row = section
        .lines()
        .take_while(|line| !line.starts_with("## ") && !line.starts_with("### "))
        .find(|line| line.starts_with(&format!("| `{vocabulary}` |")))
        .unwrap_or_else(|| panic!("`{vocabulary}` has no row in `Vocabulary values`"));
    let cell = row.trim_matches('|').split('|').nth(1).unwrap().trim();
    cell.split(", ")
        .map(|value| value.trim_matches('`').to_owned())
        .collect()
}

fn written<T: Serialize>(values: &[T]) -> Vec<String> {
    values
        .iter()
        .map(|v| match serde_json::to_value(v).unwrap() {
            serde_json::Value::String(text) => text,
            other => panic!("not a string: {other}"),
        })
        .collect()
}

/// `all` is every variant, in the document's order.
fn check<T: Serialize + core::fmt::Display>(vocabulary: &str, all: &[T]) {
    let expected = documented(vocabulary);
    assert_eq!(written(all), expected, "{vocabulary} serialized");
    let shown: Vec<String> = all.iter().map(ToString::to_string).collect();
    assert_eq!(shown, expected, "{vocabulary} Display");
}

macro_rules! vocabulary {
    ($test:ident, $name:ident: $($variant:ident),+ $(,)?) => {
        #[test]
        fn $test() {
            // Exhaustive: a variant added to the enum fails to compile here.
            #[allow(dead_code)]
            fn every(v: $name) {
                match v { $($name::$variant => (),)+ }
            }
            check(stringify!($name), &[$($name::$variant),+]);
            for v in [$($name::$variant),+] {
                let json = serde_json::to_string(&v).unwrap();
                let back: $name = serde_json::from_str(&json).unwrap();
                assert_eq!(back, v, "{json} reads back");
            }
            // A report names only the values its version knows: a string
            // outside the table is an error, never another variant.
            assert!(serde_json::from_str::<$name>("\"unlisted\"").is_err());
        }
    };
}

/// Every vocabulary, as one test each, and the names of them all.
macro_rules! vocabularies {
    ($(($test:ident, $name:ident: $($variant:ident),+ $(,)?)),+ $(,)?) => {
        $(vocabulary!($test, $name: $($variant),+);)+
        const NAMES: &[&str] = &[$(stringify!($name)),+];
    };
}

vocabularies! {
    (command_name, CommandName: Verify, Parse),
    (verified_format, VerifiedFormat:
    PeAuthenticode, MsiAuthenticode, CabAuthenticode, NavxAuthenticode,
    PowershellAuthenticode, PowershellXmlAuthenticode, VbscriptAuthenticode,
    JscriptAuthenticode, WsfAuthenticode, AppxAuthenticode, RdpSignedSettings, CatalogAuthenticode),
    (inspected_format, InspectedFormat: Pe, Cms, Cab, Navx),
    (revocation_method, RevocationMethod: Crl),
    (dated_revocation_reason, DatedRevocationReason: Unspecified, AffiliationChanged, Superseded, CessationOfOperation),
    (timestamp_kind, TimestampKind: Rfc3161, Pkcs9Countersignature),
    (inspection_child_kind, InspectionChildKind: Nested, Rfc3161, Pkcs9Countersignature),
    (appx_package_type, AppxPackageType: Application, Resource),
    (appx_architecture, AppxArchitecture: Neutral, X86, X64, Arm, Arm64),
    (rdp_sign_scope, RdpSignScope: FullAddress, AlternateFullAddress, Pcb, UseRedirectionServerName, ServerPort, NegotiateSecurityLayer, EnableCredSspSupport, DisableConnectionSharing, AutoReconnectionEnabled, GatewayHostname, GatewayUsageMethod, GatewayProfileUsageMethod, GatewayCredentialsSource, SupportUrl, PromptCredentialOnce, RequirePreAuthentication, PreAuthenticationServerAddress, AlternateShell, ShellWorkingDirectory, RemoteApplicationProgram, RemoteApplicationExpandWorkingdir, RemoteApplicationMode, RemoteApplicationGuid, RemoteApplicationName, RemoteApplicationIcon, RemoteApplicationFile, RemoteApplicationFileExtensions, RemoteApplicationCmdLine, RemoteApplicationExpandCmdLine, PromptForCredentials, AuthenticationLevel, AudioMode, RedirectDrives, RedirectPrinters, RedirectComPorts, RedirectSmartCards, RedirectPosDevices, RedirectClipboard, DevicesToRedirect, DrivesToRedirect, LoadBalanceInfo, RedirectDirectX, RdgIsKdcProxy, KdcProxyName, EventLogUploadAddress, EnableRdsAadAuth, RedirectWebAuthn, RedirectTextProcessing, AllowedSecurityProtocols, RemoteDesktopName, ArmPath, Geo, AadTenantId, GatewayBrokeringType, DiagnosticServiceUrl, ResourceProvider, WvdEndpointPool, WorkspaceId),
    (appx_component, AppxComponent: Axpc, Axcd, Axct, Axbm, Axci),
    (key_usage_name, KeyUsageName:
    DigitalSignature, ContentCommitment, KeyEncipherment, DataEncipherment,
    KeyAgreement, KeyCertSign, CrlSign, EncipherOnly, DecipherOnly),
    (name_attribute_name, NameAttributeName: Cn, O, Ou, C, L, St, EmailAddress),
    (oid_name, OidName:
    ServerAuth, ClientAuth, CodeSigning, TimeStamping, AnyExtendedKeyUsage,
    RsaEncryption, Sha256WithRsa, Sha384WithRsa, Sha512WithRsa, EcPublicKey,
    EcdsaSha256, EcdsaSha384),
}

/// LIB-T026: the enums a log record names a code, a stage or a revocation
/// status by. Each writes, through `Display` and `as_str`, the string the
/// JSON result writes, so a record and the result spell it alike. Listed by
/// an exhaustive `match`, so a new variant fails to compile here until it is
/// listed. Their values are documented elsewhere (`docs/problems.md` for the
/// codes), so they have no row under `Vocabulary values`.
macro_rules! displayed_as_written {
    ($test:ident, $name:ident: $($variant:ident),+ $(,)?) => {
        #[test]
        fn $test() {
            #[allow(dead_code)]
            fn every(v: $name) {
                match v { $($name::$variant => (),)+ }
            }
            for v in [$($name::$variant),+] {
                let written = written(core::slice::from_ref(&v)).remove(0);
                assert_eq!(v.as_str(), written, "{v:?} as_str");
                assert_eq!(v.to_string(), written, "{v:?} Display");
            }
        }
    };
}

displayed_as_written!(error_code_is_displayed_as_written, ErrorCode:
    InvalidPe, InvalidMsi, InvalidCab, InvalidNavx, NavxDigestMismatch, InvalidPowershell, InvalidWsh, InvalidRdp, InvalidAppx, UnsupportedAppx, AppxDigestMismatch, BlockHashMismatch, AppxPublisherMismatch, UnsupportedRdpScope, ScriptDigestMismatch, CabDigestMismatch, PackageDigestMismatch, ExtendedDigestMismatch, UnsupportedFormat, FileNotInCatalog, Unsigned, InvalidCertificateTable, DuplicateCertificateEntry, MalformedCms, ResourceLimitExceeded, UnsupportedAlgorithm, WeakAlgorithm, ImageDigestMismatch, PageHashMismatch, InvalidSignature, AmbiguousSignerCertificate, ContentDigestMismatch, InvalidTimestamp, TimestampImprintMismatch, TimestampInFuture, CertificateExpired, CertificateNotYetValid, UntrustedRoot, InvalidEku, InvalidKeyUsage, CertificateRevoked, CrlExpired, CrlNotYetValid, InvalidCrlSignature, RevocationUnknown, CrlFetchFailed, CrlFetchDenied, CrlFetchAborted, InvalidCrl, InvalidCertificate, CertificateChainInvalid, ReadFailed, Configuration, InternalError);
displayed_as_written!(stage_is_displayed_as_written, Stage:
    Input, Pe, CertificateTable, Cms, Catalog, ImageDigest, Msi, Cab, Navx, Powershell, Wsh, Rdp, Appx, BlockMap, ScriptDigest, PackageDigest, PageHashes, Timestamp, Certificate, CertificateChain, Revocation, Configuration);
displayed_as_written!(revocation_status_is_displayed_as_written, RevocationStatus:
    Good, NotChecked);

/// The enum names a table lists, in order, down to the next blank line.
fn table_names(section: &str) -> Vec<String> {
    section
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            let cell = line.trim_matches('|').split('|').next().unwrap().trim();
            cell.trim_matches('`').to_owned()
        })
        .collect()
}

/// The document's claim that every enum from `CommandName` on has a row of
/// values: the first table's enums from there, the values table's rows and
/// the `vocabularies!` list above are one set.
#[test]
fn every_enum_from_command_name_on_has_a_values_row_and_a_test() {
    let document = include_str!("../../../docs/compatibility.md");
    let after = |heading: &str| {
        let start = document
            .find(heading)
            .unwrap_or_else(|| panic!("no {heading}"));
        &document[start + heading.len()..]
    };
    let listed = table_names(after("\n## Vocabularies\n"));
    let from = listed.iter().position(|n| n == "CommandName").unwrap();
    let mut listed: Vec<String> = listed[from..].to_vec();
    let mut values = table_names(after("\n### Vocabulary values\n"));
    let mut tested: Vec<String> = NAMES.iter().map(|n| (*n).to_owned()).collect();
    listed.sort();
    values.sort();
    tested.sort();
    assert_eq!(listed, values, "the first table and the values table");
    assert_eq!(values, tested, "the values table and vocabularies!");
}

/// INSPECT-T005: the parse command section of `docs/library.md` names, as
/// the values of a result's `format`, every `InspectedFormat` the type can
/// hold and no other, in the order `Vocabulary values` lists them. The
/// `inspected_format` test above ties that row to the enum, so a new variant
/// fails here until this section names it too.
#[test]
fn the_parse_command_section_names_every_inspected_format() {
    let document = include_str!("../../../docs/library.md");
    let section = document
        .split("\n## Parse command\n")
        .nth(1)
        .expect("the document has a `Parse command` section");
    let section = section.split("\n## ").next().unwrap();
    // One line of prose, so a list wrapped across lines reads the same.
    let text = section.split_whitespace().collect::<Vec<_>>().join(" ");
    let marker = "`format` (";
    assert_eq!(
        text.matches(marker).count(),
        1,
        "the section gives the values of `format` once"
    );
    // The values end where the parenthesis or its explanation (`: ...`) starts.
    let list = text.split(marker).nth(1).unwrap();
    let list = list.split([')', ':']).next().unwrap();
    let named: Vec<String> = list
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert_eq!(named, documented("InspectedFormat"));
}

/// LIB-T027: the parser's own enums, which the report types are mapped from,
/// name the same strings, and the parser reads no other string. The report
/// enums are closed because the parser rejects the rest, so this fails if a
/// parser value stops being mapped or a rejected one is accepted.
#[test]
fn the_parser_enums_and_the_report_enums_name_the_same_strings() {
    use crate::parse::{AppxArchitecture as P, RdpScope};
    let parsed: Vec<&str> = [P::Neutral, P::X86, P::X64, P::Arm, P::Arm64]
        .iter()
        .map(|a| crate::appx::architecture(*a).as_str())
        .collect();
    assert_eq!(parsed, documented("AppxArchitecture"));
    for name in &parsed {
        assert_eq!(P::from_manifest(name).unwrap().as_str(), *name);
    }
    // Microsoft's schema lists `x86a64`; rssig does not support it.
    for other in ["x86a64", "X64", "", "any", "ia64", " x64"] {
        assert!(P::from_manifest(other).is_none(), "{other:?}");
    }

    let scopes: Vec<&str> = RdpScope::ALL
        .iter()
        .map(|s| crate::rdp::sign_scope(*s).as_str())
        .collect();
    assert_eq!(scopes, documented("RdpSignScope"));
    for scope in RdpScope::ALL {
        assert_eq!(scope.name(), crate::rdp::sign_scope(*scope).as_str());
        assert_eq!(RdpScope::from_name(scope.name()), Some(*scope));
    }
    for other in [
        "full address",
        "FULL ADDRESS",
        "",
        "Full Address ",
        "desktopwidth",
    ] {
        assert!(RdpScope::from_name(other).is_none(), "{other:?}");
    }
}
