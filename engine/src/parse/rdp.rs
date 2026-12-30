//! Untrusted RDP setting framing, scope coverage, and canonical detached CMS input.
use super::{Error, ErrorKind, TextEncoding};
use alloc::{
    borrow::{Cow, ToOwned},
    collections::BTreeSet,
    format,
    string::String,
    vec::Vec,
};
use anyhow::{Context, Result, ensure};
use base64ct::{Base64, Encoding};
pub(crate) const MAX_FILE: usize = 16 * 1024 * 1024;
pub(crate) const MAX_SETTINGS: usize = 4096;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RdpValueType {
    String,
    Integer,
    Binary,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RdpSetting {
    pub name: String,
    pub value_type: RdpValueType,
    pub value: String,
}
/// Untrusted scoped RDP settings and canonical detached CMS input.
/// Membership in `signed_settings` is a stored scope assertion, not a verified claim.
#[derive(Debug)]
pub struct Rdp<'a> {
    bytes: &'a [u8],
    text: String,
    signature: Vec<u8>,
    canonical: Vec<u8>,
    signscope: Vec<RdpScope>,
    signed_settings: Vec<RdpSetting>,
    unsigned_settings: Vec<RdpSetting>,
}
// Kept typed so the verifier can preserve the unsupported-scope detail.
#[derive(Debug)]
pub(crate) struct UnsupportedScope {
    pub(crate) entry: String,
}
impl core::fmt::Display for UnsupportedScope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unsupported RDP signature scope entry")
    }
}
impl core::error::Error for UnsupportedScope {}
fn decode(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.len() <= MAX_FILE, "RDP file exceeds 16 MiB limit");
    let text = if bytes.starts_with(&[255, 254]) || bytes.starts_with(&[254, 255]) {
        ensure!(bytes.len().is_multiple_of(2), "odd-length UTF-16 RDP file");
        let units: Vec<_> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| {
                if bytes[0] == 255 {
                    u16::from_le_bytes(*b)
                } else {
                    u16::from_be_bytes(*b)
                }
            })
            .collect();
        String::from_utf16(&units)?
    } else {
        core::str::from_utf8(bytes)?.to_owned()
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    ensure!(!text.contains('\0'), "NUL or unsupported RDP encoding");
    Ok(text.to_owned())
}
/// The base64 of a `signature` value without the spaces of either layout of
/// RDP-011: two after each run of 64 characters and after the last, shorter or
/// not, or one between runs.
fn unspaced(value: &str) -> Result<Cow<'_, str>> {
    if !value.contains(' ') {
        return Ok(value.into());
    }
    let (runs, gap) = match value.strip_suffix("  ") {
        Some(runs) => (runs, "  "),
        None => (value, " "),
    };
    let mut base64 = String::with_capacity(runs.len());
    let mut runs = runs.split(gap).peekable();
    while let Some(run) = runs.next() {
        let last = runs.peek().is_none();
        ensure!(
            !run.contains(' ') && (run.len() == 64 || last && (1..64).contains(&run.len())),
            "spaces of an RDP signature follow no known layout"
        );
        base64.push_str(run);
    }
    Ok(base64.into())
}
impl<'a> Rdp<'a> {
    pub fn parse(bytes: &'a [u8]) -> core::result::Result<Self, Error> {
        Self::parse_inner(bytes).map_err(|e| Error::new(ErrorKind::InvalidRdp, e))
    }
    fn parse_inner(bytes: &'a [u8]) -> Result<Self> {
        let text = decode(bytes)?;
        let normalized = text.replace("\r\n", "\n");
        ensure!(!normalized.contains('\r'), "lone CR in RDP text");
        let mut keys = BTreeSet::new();
        let mut settings = Vec::new();
        let mut scope = None;
        let mut signature = None;
        for line in normalized
            .strip_suffix('\n')
            .unwrap_or(&normalized)
            .split('\n')
        {
            // The spaces that end a `signature` value are `unspaced`'s to judge.
            let unpadded = if line.starts_with("signature:s:") {
                line.trim_end_matches(' ')
            } else {
                line
            };
            ensure!(
                !line.is_empty() && unpadded.trim() == unpadded,
                "blank or padded RDP line"
            );
            let mut parts = line.splitn(3, ':');
            let name = parts.next().unwrap();
            let kind = parts.next().context("missing RDP value type")?;
            let value = parts.next().context("missing RDP setting value")?;
            ensure!(
                !name.is_empty()
                    && name.trim() == name
                    && (name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b' ')
                        // The two scoped keys with a hyphen (RDP-004).
                        || RdpScope::ALL.iter().any(|s| s.setting_key() == name)),
                "invalid RDP setting name"
            );
            let key = name.to_ascii_lowercase();
            ensure!(
                keys.insert(key.clone()),
                "duplicate RDP setting: {}",
                crate::quoted::in_words(name)
            );
            ensure!(keys.len() <= MAX_SETTINGS, "too many RDP settings");
            // Microsoft writes this one name with capitals, type `s` (RDP-004).
            ensure!(
                name == key || name == "SmartRawPrinters" && kind == "s",
                "noncanonical RDP setting name casing"
            );
            ensure!(
                !value.chars().any(char::is_control),
                "control character in RDP setting"
            );
            let value_type = match kind {
                "s" => RdpValueType::String,
                "i" => {
                    value.parse::<i32>().context("invalid RDP integer")?;
                    RdpValueType::Integer
                }
                "b" => {
                    ensure!(
                        value.len().is_multiple_of(2)
                            && value.bytes().all(|c| c.is_ascii_hexdigit()),
                        "invalid binary RDP setting"
                    );
                    RdpValueType::Binary
                }
                _ => anyhow::bail!("unsupported RDP value type"),
            };
            if key == "signscope" || key == "signature" {
                ensure!(kind == "s", "RDP signature metadata must have string type");
                if key == "signscope" {
                    scope = Some(value);
                } else {
                    signature = Some(value);
                }
            } else {
                settings.push((
                    RdpSetting {
                        name: key,
                        value_type,
                        value: value.into(),
                    },
                    line,
                ));
            }
        }
        let Some(encoded) = signature else {
            ensure!(scope.is_none(), "RDP scope without signature");
            return Err(Error::new(
                ErrorKind::UnsignedRdp,
                anyhow::anyhow!("RDP file has no signature"),
            )
            .into());
        };
        let scope = scope.context("RDP signature without signscope")?;
        ensure!(!scope.is_empty(), "empty RDP signature scope");
        let mut used = BTreeSet::new();
        let mut names = Vec::new();
        let mut signed_settings = Vec::new();
        let mut canonical = String::new();
        for name in scope.split(',') {
            ensure!(used.insert(name.to_owned()), "duplicate RDP scope entry");
            let scope_name = RdpScope::from_name(name).ok_or_else(|| {
                Error::new(
                    ErrorKind::UnsupportedRdpScope,
                    UnsupportedScope {
                        entry: name.to_owned(),
                    }
                    .into(),
                )
            })?;
            let (key, kind) = (scope_name.setting_key(), scope_name.value_kind());
            let (setting, line) = settings
                .iter()
                .find(|(s, _)| s.name == key)
                .with_context(|| format!("missing RDP scoped setting: {name}"))?;
            let actual = match setting.value_type {
                RdpValueType::String => "s",
                RdpValueType::Integer => "i",
                RdpValueType::Binary => "b",
            };
            ensure!(
                actual == kind,
                "RDP scoped setting has incorrect type: {name}"
            );
            names.push(scope_name);
            signed_settings.push(setting.clone());
            canonical.push_str(line);
            canonical.push_str("\r\n");
        }
        ensure!(
            signed_settings
                .iter()
                .any(|s| s.name == "full address" && !s.value.is_empty()),
            "RDP scope must include a nonempty Full Address"
        );
        for scope in RdpScope::ALL.iter().filter(|s| s.signed_if_present()) {
            let key = scope.setting_key();
            ensure!(
                names.contains(scope) || !keys.contains(key),
                "RDP setting outside the signature scope: {key}"
            );
        }
        canonical.push_str("signscope:s:");
        canonical.push_str(scope);
        canonical.push_str("\r\n\0");
        let canonical: Vec<_> = canonical
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let unsigned_settings = settings
            .into_iter()
            .filter(|(s, _)| !signed_settings.iter().any(|v| v.name == s.name))
            .map(|(s, _)| s)
            .collect();
        let blob = Base64::decode_vec(&unspaced(encoded)?)
            .map_err(|e| anyhow::anyhow!("invalid RDP signature base64: {e}"))?;
        ensure!(blob.len() >= 12, "truncated RDP signature header");
        ensure!(
            blob[..8] == [1, 0, 1, 0, 1, 0, 0, 0],
            "unsupported RDP signature header"
        );
        let len = u32::from_le_bytes(blob[8..12].try_into()?) as usize;
        ensure!(
            len > 0 && len == blob.len() - 12,
            "RDP signature length mismatch or trailing data"
        );
        let signature = blob[12..].to_vec();
        Ok(Self {
            bytes,
            text,
            signature,
            canonical,
            signscope: names,
            signed_settings,
            unsigned_settings,
        })
    }
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn encoding(&self) -> TextEncoding {
        TextEncoding::detect(self.bytes)
    }
    /// Decoded text without the encoding BOM, preserving stored line endings.
    pub fn decoded_text(&self) -> &str {
        &self.text
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    /// UTF-16LE scoped lines and signscope, ending in CRLF and a NUL code unit.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }
    /// Scope membership is an unauthenticated assertion until verification succeeds.
    pub fn signscope(&self) -> &[RdpScope] {
        &self.signscope
    }
    pub fn signed_settings(&self) -> &[RdpSetting] {
        &self.signed_settings
    }
    pub fn unsigned_settings(&self) -> &[RdpSetting] {
        &self.unsigned_settings
    }
}
/// One name `signscope` may list (LIB-T027): the display name a scope line
/// writes, the setting it covers and that setting's type letter, pinned to
/// the sources of RDP-002. A name outside this list is
/// `ErrorKind::UnsupportedRdpScope`, so a parsed scope holds these alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdpScope {
    FullAddress,
    AlternateFullAddress,
    Pcb,
    UseRedirectionServerName,
    ServerPort,
    NegotiateSecurityLayer,
    EnableCredSspSupport,
    DisableConnectionSharing,
    AutoReconnectionEnabled,
    GatewayHostname,
    GatewayUsageMethod,
    GatewayProfileUsageMethod,
    GatewayCredentialsSource,
    SupportUrl,
    PromptCredentialOnce,
    RequirePreAuthentication,
    PreAuthenticationServerAddress,
    AlternateShell,
    ShellWorkingDirectory,
    RemoteApplicationProgram,
    RemoteApplicationExpandWorkingdir,
    RemoteApplicationMode,
    RemoteApplicationGuid,
    RemoteApplicationName,
    RemoteApplicationIcon,
    RemoteApplicationFile,
    RemoteApplicationFileExtensions,
    RemoteApplicationCmdLine,
    RemoteApplicationExpandCmdLine,
    PromptForCredentials,
    AuthenticationLevel,
    AudioMode,
    RedirectDrives,
    RedirectPrinters,
    RedirectComPorts,
    RedirectSmartCards,
    RedirectPosDevices,
    RedirectClipboard,
    DevicesToRedirect,
    DrivesToRedirect,
    LoadBalanceInfo,
    RedirectDirectX,
    RdgIsKdcProxy,
    KdcProxyName,
    EventLogUploadAddress,
    EnableRdsAadAuth,
    RedirectWebAuthn,
    RedirectTextProcessing,
    AllowedSecurityProtocols,
    RemoteDesktopName,
    ArmPath,
    Geo,
    AadTenantId,
    GatewayBrokeringType,
    DiagnosticServiceUrl,
    ResourceProvider,
    WvdEndpointPool,
    WorkspaceId,
}
impl RdpScope {
    /// Every scope: RAWeb's list in its order, IronRDP's two more, then the
    /// names of Azure Virtual Desktop.
    pub const ALL: &'static [Self] = &[
        Self::FullAddress,
        Self::AlternateFullAddress,
        Self::Pcb,
        Self::UseRedirectionServerName,
        Self::ServerPort,
        Self::NegotiateSecurityLayer,
        Self::EnableCredSspSupport,
        Self::DisableConnectionSharing,
        Self::AutoReconnectionEnabled,
        Self::GatewayHostname,
        Self::GatewayUsageMethod,
        Self::GatewayProfileUsageMethod,
        Self::GatewayCredentialsSource,
        Self::SupportUrl,
        Self::PromptCredentialOnce,
        Self::RequirePreAuthentication,
        Self::PreAuthenticationServerAddress,
        Self::AlternateShell,
        Self::ShellWorkingDirectory,
        Self::RemoteApplicationProgram,
        Self::RemoteApplicationExpandWorkingdir,
        Self::RemoteApplicationMode,
        Self::RemoteApplicationGuid,
        Self::RemoteApplicationName,
        Self::RemoteApplicationIcon,
        Self::RemoteApplicationFile,
        Self::RemoteApplicationFileExtensions,
        Self::RemoteApplicationCmdLine,
        Self::RemoteApplicationExpandCmdLine,
        Self::PromptForCredentials,
        Self::AuthenticationLevel,
        Self::AudioMode,
        Self::RedirectDrives,
        Self::RedirectPrinters,
        Self::RedirectComPorts,
        Self::RedirectSmartCards,
        Self::RedirectPosDevices,
        Self::RedirectClipboard,
        Self::DevicesToRedirect,
        Self::DrivesToRedirect,
        Self::LoadBalanceInfo,
        Self::RedirectDirectX,
        Self::RdgIsKdcProxy,
        Self::KdcProxyName,
        Self::EventLogUploadAddress,
        Self::EnableRdsAadAuth,
        Self::RedirectWebAuthn,
        Self::RedirectTextProcessing,
        Self::AllowedSecurityProtocols,
        Self::RemoteDesktopName,
        Self::ArmPath,
        Self::Geo,
        Self::AadTenantId,
        Self::GatewayBrokeringType,
        Self::DiagnosticServiceUrl,
        Self::ResourceProvider,
        Self::WvdEndpointPool,
        Self::WorkspaceId,
    ];
    /// The name as written in `signscope`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FullAddress => "Full Address",
            Self::AlternateFullAddress => "Alternate Full Address",
            Self::Pcb => "PCB",
            Self::UseRedirectionServerName => "Use Redirection Server Name",
            Self::ServerPort => "Server Port",
            Self::NegotiateSecurityLayer => "Negotiate Security Layer",
            Self::EnableCredSspSupport => "EnableCredSspSupport",
            Self::DisableConnectionSharing => "DisableConnectionSharing",
            Self::AutoReconnectionEnabled => "AutoReconnection Enabled",
            Self::GatewayHostname => "GatewayHostname",
            Self::GatewayUsageMethod => "GatewayUsageMethod",
            Self::GatewayProfileUsageMethod => "GatewayProfileUsageMethod",
            Self::GatewayCredentialsSource => "GatewayCredentialsSource",
            Self::SupportUrl => "Support URL",
            Self::PromptCredentialOnce => "PromptCredentialOnce",
            Self::RequirePreAuthentication => "Require pre-authentication",
            Self::PreAuthenticationServerAddress => "Pre-authentication server address",
            Self::AlternateShell => "Alternate Shell",
            Self::ShellWorkingDirectory => "Shell Working Directory",
            Self::RemoteApplicationProgram => "RemoteApplicationProgram",
            Self::RemoteApplicationExpandWorkingdir => "RemoteApplicationExpandWorkingdir",
            Self::RemoteApplicationMode => "RemoteApplicationMode",
            Self::RemoteApplicationGuid => "RemoteApplicationGuid",
            Self::RemoteApplicationName => "RemoteApplicationName",
            Self::RemoteApplicationIcon => "RemoteApplicationIcon",
            Self::RemoteApplicationFile => "RemoteApplicationFile",
            Self::RemoteApplicationFileExtensions => "RemoteApplicationFileExtensions",
            Self::RemoteApplicationCmdLine => "RemoteApplicationCmdLine",
            Self::RemoteApplicationExpandCmdLine => "RemoteApplicationExpandCmdLine",
            Self::PromptForCredentials => "Prompt For Credentials",
            Self::AuthenticationLevel => "Authentication Level",
            Self::AudioMode => "AudioMode",
            Self::RedirectDrives => "RedirectDrives",
            Self::RedirectPrinters => "RedirectPrinters",
            Self::RedirectComPorts => "RedirectCOMPorts",
            Self::RedirectSmartCards => "RedirectSmartCards",
            Self::RedirectPosDevices => "RedirectPOSDevices",
            Self::RedirectClipboard => "RedirectClipboard",
            Self::DevicesToRedirect => "DevicesToRedirect",
            Self::DrivesToRedirect => "DrivesToRedirect",
            Self::LoadBalanceInfo => "LoadBalanceInfo",
            Self::RedirectDirectX => "RedirectDirectX",
            Self::RdgIsKdcProxy => "RDGIsKDCProxy",
            Self::KdcProxyName => "KDCProxyName",
            Self::EventLogUploadAddress => "EventLogUploadAddress",
            Self::EnableRdsAadAuth => "EnableRdsAadAuth",
            Self::RedirectWebAuthn => "RedirectWebAuthn",
            Self::RedirectTextProcessing => "RedirectTextProcessing",
            Self::AllowedSecurityProtocols => "allowed security protocols",
            Self::RemoteDesktopName => "RemoteDesktopName",
            Self::ArmPath => "ArmPath",
            Self::Geo => "Geo",
            Self::AadTenantId => "AADTenantId",
            Self::GatewayBrokeringType => "GatewayBrokeringtype",
            Self::DiagnosticServiceUrl => "DiagnosticServiceUrl",
            Self::ResourceProvider => "ResourceProvider",
            Self::WvdEndpointPool => "Wvd Endpoint Pool",
            Self::WorkspaceId => "Workspace Id",
        }
    }
    /// The lowercase key of the setting this scope covers.
    const fn setting_key(self) -> &'static str {
        match self {
            Self::FullAddress => "full address",
            Self::AlternateFullAddress => "alternate full address",
            Self::Pcb => "pcb",
            Self::UseRedirectionServerName => "use redirection server name",
            Self::ServerPort => "server port",
            Self::NegotiateSecurityLayer => "negotiate security layer",
            Self::EnableCredSspSupport => "enablecredsspsupport",
            Self::DisableConnectionSharing => "disableconnectionsharing",
            Self::AutoReconnectionEnabled => "autoreconnection enabled",
            Self::GatewayHostname => "gatewayhostname",
            Self::GatewayUsageMethod => "gatewayusagemethod",
            Self::GatewayProfileUsageMethod => "gatewayprofileusagemethod",
            Self::GatewayCredentialsSource => "gatewaycredentialssource",
            Self::SupportUrl => "support url",
            Self::PromptCredentialOnce => "promptcredentialonce",
            Self::RequirePreAuthentication => "require pre-authentication",
            Self::PreAuthenticationServerAddress => "pre-authentication server address",
            Self::AlternateShell => "alternate shell",
            Self::ShellWorkingDirectory => "shell working directory",
            Self::RemoteApplicationProgram => "remoteapplicationprogram",
            Self::RemoteApplicationExpandWorkingdir => "remoteapplicationexpandworkingdir",
            Self::RemoteApplicationMode => "remoteapplicationmode",
            Self::RemoteApplicationGuid => "remoteapplicationguid",
            Self::RemoteApplicationName => "remoteapplicationname",
            Self::RemoteApplicationIcon => "remoteapplicationicon",
            Self::RemoteApplicationFile => "remoteapplicationfile",
            Self::RemoteApplicationFileExtensions => "remoteapplicationfileextensions",
            Self::RemoteApplicationCmdLine => "remoteapplicationcmdline",
            Self::RemoteApplicationExpandCmdLine => "remoteapplicationexpandcmdline",
            Self::PromptForCredentials => "prompt for credentials",
            Self::AuthenticationLevel => "authentication level",
            Self::AudioMode => "audiomode",
            Self::RedirectDrives => "redirectdrives",
            Self::RedirectPrinters => "redirectprinters",
            Self::RedirectComPorts => "redirectcomports",
            Self::RedirectSmartCards => "redirectsmartcards",
            Self::RedirectPosDevices => "redirectposdevices",
            Self::RedirectClipboard => "redirectclipboard",
            Self::DevicesToRedirect => "devicestoredirect",
            Self::DrivesToRedirect => "drivestoredirect",
            Self::LoadBalanceInfo => "loadbalanceinfo",
            Self::RedirectDirectX => "redirectdirectx",
            Self::RdgIsKdcProxy => "rdgiskdcproxy",
            Self::KdcProxyName => "kdcproxyname",
            Self::EventLogUploadAddress => "eventloguploadaddress",
            Self::EnableRdsAadAuth => "enablerdsaadauth",
            Self::RedirectWebAuthn => "redirectwebauthn",
            Self::RedirectTextProcessing => "redirecttextprocessing",
            Self::AllowedSecurityProtocols => "allowed security protocols",
            Self::RemoteDesktopName => "remotedesktopname",
            Self::ArmPath => "armpath",
            Self::Geo => "geo",
            Self::AadTenantId => "aadtenantid",
            Self::GatewayBrokeringType => "gatewaybrokeringtype",
            Self::DiagnosticServiceUrl => "diagnosticserviceurl",
            Self::ResourceProvider => "resourceprovider",
            Self::WvdEndpointPool => "wvd endpoint pool",
            Self::WorkspaceId => "workspace id",
        }
    }
    /// The type letter of that setting (`s`, `i`).
    const fn value_kind(self) -> &'static str {
        match self {
            Self::FullAddress => "s",
            Self::AlternateFullAddress => "s",
            Self::Pcb => "s",
            Self::UseRedirectionServerName => "i",
            Self::ServerPort => "i",
            Self::NegotiateSecurityLayer => "i",
            Self::EnableCredSspSupport => "i",
            Self::DisableConnectionSharing => "i",
            Self::AutoReconnectionEnabled => "i",
            Self::GatewayHostname => "s",
            Self::GatewayUsageMethod => "i",
            Self::GatewayProfileUsageMethod => "i",
            Self::GatewayCredentialsSource => "i",
            Self::SupportUrl => "s",
            Self::PromptCredentialOnce => "i",
            Self::RequirePreAuthentication => "i",
            Self::PreAuthenticationServerAddress => "s",
            Self::AlternateShell => "s",
            Self::ShellWorkingDirectory => "s",
            Self::RemoteApplicationProgram => "s",
            Self::RemoteApplicationExpandWorkingdir => "s",
            Self::RemoteApplicationMode => "i",
            Self::RemoteApplicationGuid => "s",
            Self::RemoteApplicationName => "s",
            Self::RemoteApplicationIcon => "s",
            Self::RemoteApplicationFile => "s",
            Self::RemoteApplicationFileExtensions => "s",
            Self::RemoteApplicationCmdLine => "s",
            Self::RemoteApplicationExpandCmdLine => "s",
            Self::PromptForCredentials => "i",
            Self::AuthenticationLevel => "i",
            Self::AudioMode => "i",
            Self::RedirectDrives => "i",
            Self::RedirectPrinters => "i",
            Self::RedirectComPorts => "i",
            Self::RedirectSmartCards => "i",
            Self::RedirectPosDevices => "i",
            Self::RedirectClipboard => "i",
            Self::DevicesToRedirect => "s",
            Self::DrivesToRedirect => "s",
            Self::LoadBalanceInfo => "s",
            Self::RedirectDirectX => "i",
            Self::RdgIsKdcProxy => "i",
            Self::KdcProxyName => "s",
            Self::EventLogUploadAddress => "s",
            Self::EnableRdsAadAuth => "i",
            Self::RedirectWebAuthn => "i",
            Self::RedirectTextProcessing => "i",
            Self::AllowedSecurityProtocols => "s",
            Self::RemoteDesktopName => "s",
            Self::ArmPath => "s",
            Self::Geo => "s",
            Self::AadTenantId => "s",
            Self::GatewayBrokeringType => "i",
            Self::DiagnosticServiceUrl => "s",
            Self::ResourceProvider => "s",
            Self::WvdEndpointPool => "s",
            Self::WorkspaceId => "s",
        }
    }
    /// Whether a signed file that has the setting must sign it (RDP-002).
    const fn signed_if_present(self) -> bool {
        !matches!(
            self,
            Self::EventLogUploadAddress
                | Self::RemoteDesktopName
                | Self::ArmPath
                | Self::Geo
                | Self::AadTenantId
                | Self::GatewayBrokeringType
                | Self::DiagnosticServiceUrl
                | Self::ResourceProvider
                | Self::WvdEndpointPool
                | Self::WorkspaceId
        )
    }
    /// The scope written exactly as `name`, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|scope| scope.name() == name)
    }
}

#[cfg(test)]
mod scope_tests {
    use super::RdpScope;
    use alloc::vec::Vec;

    /// RDP-002: the rows are nfedera's `securesettings` (`rdpsign.py:29-75`),
    /// then the last two of RAWeb's `RdpSignableProperties.cs:59-60`, the last
    /// two of IronRDP's `rdp_signature.rs:82-83` and nine of a file Azure
    /// Virtual Desktop signed, written out so that a wrong row of the tables
    /// above fails.
    #[test]
    fn each_scope_name_stands_for_one_key_and_type() {
        let table = [
            ("Full Address", "full address", "s"),
            ("Alternate Full Address", "alternate full address", "s"),
            ("PCB", "pcb", "s"),
            (
                "Use Redirection Server Name",
                "use redirection server name",
                "i",
            ),
            ("Server Port", "server port", "i"),
            ("Negotiate Security Layer", "negotiate security layer", "i"),
            ("EnableCredSspSupport", "enablecredsspsupport", "i"),
            ("DisableConnectionSharing", "disableconnectionsharing", "i"),
            ("AutoReconnection Enabled", "autoreconnection enabled", "i"),
            ("GatewayHostname", "gatewayhostname", "s"),
            ("GatewayUsageMethod", "gatewayusagemethod", "i"),
            (
                "GatewayProfileUsageMethod",
                "gatewayprofileusagemethod",
                "i",
            ),
            ("GatewayCredentialsSource", "gatewaycredentialssource", "i"),
            ("Support URL", "support url", "s"),
            ("PromptCredentialOnce", "promptcredentialonce", "i"),
            (
                "Require pre-authentication",
                "require pre-authentication",
                "i",
            ),
            (
                "Pre-authentication server address",
                "pre-authentication server address",
                "s",
            ),
            ("Alternate Shell", "alternate shell", "s"),
            ("Shell Working Directory", "shell working directory", "s"),
            ("RemoteApplicationProgram", "remoteapplicationprogram", "s"),
            (
                "RemoteApplicationExpandWorkingdir",
                "remoteapplicationexpandworkingdir",
                "s",
            ),
            ("RemoteApplicationMode", "remoteapplicationmode", "i"),
            ("RemoteApplicationGuid", "remoteapplicationguid", "s"),
            ("RemoteApplicationName", "remoteapplicationname", "s"),
            ("RemoteApplicationIcon", "remoteapplicationicon", "s"),
            ("RemoteApplicationFile", "remoteapplicationfile", "s"),
            (
                "RemoteApplicationFileExtensions",
                "remoteapplicationfileextensions",
                "s",
            ),
            ("RemoteApplicationCmdLine", "remoteapplicationcmdline", "s"),
            (
                "RemoteApplicationExpandCmdLine",
                "remoteapplicationexpandcmdline",
                "s",
            ),
            ("Prompt For Credentials", "prompt for credentials", "i"),
            ("Authentication Level", "authentication level", "i"),
            ("AudioMode", "audiomode", "i"),
            ("RedirectDrives", "redirectdrives", "i"),
            ("RedirectPrinters", "redirectprinters", "i"),
            ("RedirectCOMPorts", "redirectcomports", "i"),
            ("RedirectSmartCards", "redirectsmartcards", "i"),
            ("RedirectPOSDevices", "redirectposdevices", "i"),
            ("RedirectClipboard", "redirectclipboard", "i"),
            ("DevicesToRedirect", "devicestoredirect", "s"),
            ("DrivesToRedirect", "drivestoredirect", "s"),
            ("LoadBalanceInfo", "loadbalanceinfo", "s"),
            ("RedirectDirectX", "redirectdirectx", "i"),
            ("RDGIsKDCProxy", "rdgiskdcproxy", "i"),
            ("KDCProxyName", "kdcproxyname", "s"),
            ("EventLogUploadAddress", "eventloguploadaddress", "s"),
            ("EnableRdsAadAuth", "enablerdsaadauth", "i"),
            ("RedirectWebAuthn", "redirectwebauthn", "i"),
            ("RedirectTextProcessing", "redirecttextprocessing", "i"),
            (
                "allowed security protocols",
                "allowed security protocols",
                "s",
            ),
            ("RemoteDesktopName", "remotedesktopname", "s"),
            ("ArmPath", "armpath", "s"),
            ("Geo", "geo", "s"),
            ("AADTenantId", "aadtenantid", "s"),
            ("GatewayBrokeringtype", "gatewaybrokeringtype", "i"),
            ("DiagnosticServiceUrl", "diagnosticserviceurl", "s"),
            ("ResourceProvider", "resourceprovider", "s"),
            ("Wvd Endpoint Pool", "wvd endpoint pool", "s"),
            ("Workspace Id", "workspace id", "s"),
        ];
        let ours: Vec<_> = RdpScope::ALL
            .iter()
            .map(|scope| (scope.name(), scope.setting_key(), scope.value_kind()))
            .collect();
        assert_eq!(ours, table);
    }

    /// RDP-002: IronRDP's list (`rdp_signature.rs:35-84`) has 48 of the names,
    /// all but these.
    #[test]
    fn a_setting_of_ten_scopes_alone_may_stay_unsigned() {
        let free: Vec<_> = RdpScope::ALL
            .iter()
            .filter(|scope| !scope.signed_if_present())
            .map(|scope| scope.name())
            .collect();
        assert_eq!(
            free,
            [
                "EventLogUploadAddress",
                "RemoteDesktopName",
                "ArmPath",
                "Geo",
                "AADTenantId",
                "GatewayBrokeringtype",
                "DiagnosticServiceUrl",
                "ResourceProvider",
                "Wvd Endpoint Pool",
                "Workspace Id",
            ]
        );
        assert_eq!(RdpScope::ALL.len() - free.len(), 48);
    }
}
