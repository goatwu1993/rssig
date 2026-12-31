use core::{error, fmt};

/// The structure that could not be parsed; independent of verification policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Invalid or unsupported MSI/MSP CFB structure.
    InvalidMsi,
    /// No embedded MSI/MSP signature stream.
    UnsignedMsi,
    /// Invalid MSIX/AppX archive or package XML.
    InvalidAppx,
    /// Unsupported MSIX/AppX archive profile.
    UnsupportedAppx,
    /// No embedded MSIX/AppX signature part.
    UnsignedAppx,
    /// Invalid or unsupported PE layout.
    InvalidPe,
    /// Malformed PowerShell text encoding or hash/XML signature block.
    InvalidPowershell,
    /// The PowerShell text has no signature block.
    UnsignedPowershell,
    /// Malformed or mismatched WSH text/signature framing.
    InvalidWsh,
    /// The WSH text has no signature block.
    UnsignedWsh,
    /// WSF XML validation requires the optional xml feature.
    UnsupportedWsfXml,
    /// Malformed RDP text, settings, scope, or signature blob.
    InvalidRdp,
    /// The RDP text has no signature.
    UnsignedRdp,
    /// An RDP signscope entry is outside the supported scope table.
    UnsupportedRdpScope,
    /// The PE has no embedded signature.
    Unsigned,
    /// Invalid or unsupported CAB layout.
    InvalidCab,
    /// The CAB has no embedded signature.
    UnsignedCab,
    /// Invalid or unsupported NAVX layout.
    InvalidNavx,
    /// The NAVX has no embedded signature.
    UnsignedNavx,
    /// Invalid WIN_CERTIFICATE framing or padding.
    InvalidCertificateTable,
    /// A WIN_CERTIFICATE whose revision and type repeat an earlier entry's.
    DuplicateCertificateEntry,
    /// Invalid CMS/PKCS#7 structure.
    MalformedCms,
    /// Shared recursive inspection depth or work budget exhausted.
    InspectionLimit,
}

/// A structural parsing failure, with a typed kind and causal diagnostics.
///
/// Implements `core::error::Error`; no verifier, Serde, or `std` is required.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    pub(crate) inner: anyhow::Error,
    /// Another parser error, below whose contexts this one sits, prints this
    /// one's summary: `{}` is then the first cause, and `source()` what
    /// follows it (CLI-T011).
    summarized_above: bool,
}

impl Error {
    /// A parser error that is `inner` itself is returned as it is. One
    /// further down the chain, below contexts or as another error's
    /// `source()`, stays in it, so those layers stay in `{:#}`, the sources
    /// and `causes`, and its kind stands in place of `kind` (CLI-T007,
    /// CLI-T010). A parser error attached as an anyhow context is not a chain
    /// entry, so it is not seen, as in `VerificationError::from_internal`;
    /// the repository check
    /// `no_code_attaches_a_typed_error_as_an_anyhow_context` keeps every
    /// context text.
    pub(crate) fn new(kind: ErrorKind, mut inner: anyhow::Error) -> Self {
        let (above, kind) =
            Self::nested(&inner).map_or((None, kind), |(above, nested)| (Some(above), nested.kind));
        if above == Some(0) {
            // Nothing sits above it. The fallback keeps the chain whole as
            // below; `an_outermost_nested_parser_error_is_returned_as_it_is`
            // fails if it ever runs.
            return inner.downcast::<Self>().unwrap_or_else(|inner| Self {
                kind,
                inner,
                summarized_above: false,
            });
        }
        // Found below contexts, not as another error's `source()`.
        if let Some(nested) = inner.downcast_mut::<Self>() {
            nested.summarized_above = true;
        }
        Self {
            kind,
            inner,
            summarized_above: false,
        }
    }

    /// The first parser error in `error`'s chain, with the number of entries
    /// above it. Its kind is the kind of a parser error built on `error`, and
    /// `VerificationError::from_internal` converts the same entry, so `kind()`
    /// names the code that conversion reports, unless another typed layer
    /// decides inside that entry's own chain, with a code `kind()` need not
    /// name (CLI-T010): a `VerificationError`, or a `CertificateLimit`, whose
    /// code is `resource_limit_exceeded` where the kind is `MalformedCms`
    /// (PATH-041). Neither has a source, so neither sits above the entry.
    pub(crate) fn nested(error: &anyhow::Error) -> Option<(usize, &Self)> {
        chain_entry(error)
    }

    /// The unsupported RDP signscope entry in this error's chain. It is found
    /// whatever `kind()` is; it caused this error only when that is
    /// `UnsupportedRdpScope`, the only kind a conversion reports it for.
    ///
    /// It is the chain entry `nested` would find if it looked for the entry
    /// instead: the error anyhow holds, one below contexts, or another
    /// error's `source()` (CLI-T014). It has no source, so it ends the chain,
    /// which a nested parser error's chain ends with too: the entry is that
    /// error's, whose kind is this error's. One attached as an anyhow context
    /// value is not a chain entry, so it is not found, as a parser error there
    /// is not.
    pub fn rdp_scope_entry(&self) -> Option<&str> {
        self.caused_by::<super::rdp::UnsupportedScope>()
            .map(|e| e.entry.as_str())
    }

    /// The zero-based index of the WIN_CERTIFICATE whose revision and type
    /// repeat an earlier entry's (PE-008), found in the chain as
    /// `rdp_scope_entry` finds its entry. It caused this error only when
    /// `kind()` is `DuplicateCertificateEntry`; verification reports it as
    /// `details.entry`.
    pub fn duplicate_certificate_entry(&self) -> Option<usize> {
        self.caused_by::<super::pe::DuplicateEntry>()
            .map(|e| e.index)
    }

    /// The bound that ended an inspection (LIMIT-008), found in the chain as
    /// `rdp_scope_entry` finds its entry. It caused this error only when
    /// `kind()` is `InspectionLimit`; a conversion gives it as `details`.
    #[cfg(feature = "verify-core")]
    pub(crate) fn inspection_stop(&self) -> Option<&super::nested::InspectionStop> {
        self.caused_by()
    }

    /// The first `T` in this error's chain, a `T` that has no source. A nested
    /// parser error is asked for its own, since its `source()` passes over the
    /// first cause when it prints that cause itself.
    fn caused_by<T: error::Error + 'static>(&self) -> Option<&T> {
        match Self::nested(&self.inner) {
            Some((_, nested)) => nested.caused_by(),
            None => chain_entry(&self.inner).map(|(_, found)| found),
        }
    }

    /// Stable classification; callers should not match diagnostic prose.
    /// It is the kind of the first parser error below this one in its chain,
    /// below contexts or as another error's `source()`, or else its own.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

/// The first entry of `error`'s chain that is a `T`, with the number of
/// entries above it. `chain()` yields the error anyhow holds, each context
/// layer and each `source()` below them, not a context's value.
fn chain_entry<T: error::Error + 'static>(error: &anyhow::Error) -> Option<(usize, &T)> {
    error
        .chain()
        .enumerate()
        .find_map(|(above, entry)| entry.downcast_ref::<T>().map(|found| (above, found)))
}

impl ErrorKind {
    fn summary(self) -> &'static str {
        match self {
            Self::InvalidMsi => "invalid MSI/MSP structure",
            Self::UnsignedMsi => "unsigned MSI/MSP",
            Self::InvalidAppx => "invalid MSIX/AppX package",
            Self::UnsupportedAppx => "unsupported MSIX/AppX package",
            Self::UnsignedAppx => "unsigned MSIX/AppX package",
            Self::InvalidPe => "invalid PE",
            Self::InvalidPowershell => "invalid PowerShell script",
            Self::UnsignedPowershell => "unsigned PowerShell script",
            Self::InvalidWsh => "invalid WSH script",
            Self::UnsignedWsh => "unsigned WSH script",
            Self::UnsupportedWsfXml => "unsupported WSF XML",
            Self::InvalidRdp => "invalid RDP file",
            Self::UnsignedRdp => "unsigned RDP file",
            Self::UnsupportedRdpScope => "unsupported RDP signscope",
            Self::Unsigned => "unsigned PE",
            Self::InvalidCab => "invalid CAB",
            Self::UnsignedCab => "unsigned CAB",
            Self::InvalidNavx => "invalid NAVX",
            Self::UnsignedNavx => "unsigned NAVX",
            Self::InvalidCertificateTable => "invalid certificate table",
            Self::DuplicateCertificateEntry => "duplicate certificate table entry",
            Self::MalformedCms => "malformed CMS",
            Self::InspectionLimit => "inspection limit exceeded",
        }
    }
}

/// `{}` names what failed from the typed kind; `{:#}` adds the whole causal
/// chain. `source()` is that chain, so a reporter walking sources prints each
/// cause once. A nested parser error below contexts prints its first cause in
/// place of its summary, which is this one's (CLI-T011); one that is another
/// error's `source()` is a cause with its own summary.
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.summarized_above {
            return fmt::Display::fmt(&self.inner, f);
        }
        f.write_str(self.kind.summary())?;
        if f.alternate() {
            write!(f, ": {:#}", self.inner)?;
        }
        Ok(())
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        let first: &(dyn error::Error + 'static) = self.inner.as_ref();
        if self.summarized_above {
            first.source()
        } else {
            Some(first)
        }
    }
}

// der 0.7 only implements std::error::Error with its std feature. This
// adapter preserves the same diagnostic on both std and core-only targets.
#[derive(Debug)]
pub(crate) struct DecodeError(pub ::der::Error);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl error::Error for DecodeError {}

/// Why a certificate is refused before it is decoded (PATH-041): not malformed
/// but over a limit. Like `rdp::UnsupportedScope`, it is an entry of an error's
/// chain that `VerificationError::from_internal` finds, there as a typed layer
/// of its own: `resource_limit_exceeded`, which no signature policy sets aside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CertificateLimit {
    /// Its issuer or subject takes this many octets, header included, over
    /// [`Self::NAME_OCTETS`].
    Name(usize),
    /// Its tbsCertificate has more than [`Self::FIELDS`] elements, this many
    /// read; or this many, and its names cannot be walked though `x509-cert`
    /// decodes it.
    Fields(usize),
}

impl CertificateLimit {
    /// OpenSSL's `X509_NAME_MAX` (`crypto/x509/x_name.c`).
    pub(crate) const NAME_OCTETS: usize = 1 << 20;
    /// As many as `der::Node::children` reads of any element.
    pub(crate) const FIELDS: usize = crate::der::MAX_CHILDREN;

    /// `details.resource`, `limit`, `used` and `requested`, as the
    /// refusal of a 65th report names them.
    #[cfg(feature = "verify-core")]
    pub(crate) fn refusal(self) -> (&'static str, usize, usize, usize) {
        match self {
            Self::Name(octets) => ("certificate_name_bytes", Self::NAME_OCTETS, 0, octets),
            Self::Fields(read) => ("certificate_fields", Self::FIELDS, read, 1),
        }
    }
}

impl fmt::Display for CertificateLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(octets) => write!(
                f,
                "a certificate's name of {octets} octets is over the limit of {}",
                Self::NAME_OCTETS
            ),
            Self::Fields(read) if *read >= Self::FIELDS => {
                write!(f, "a certificate has more than {} fields", Self::FIELDS)
            }
            Self::Fields(read) => write!(
                f,
                "the names of a certificate of {read} fields cannot be located"
            ),
        }
    }
}

/// Why a certificate is not decoded: what `der` says of it, or a limit.
#[derive(Debug)]
pub(crate) enum CertificateError {
    Der(::der::Error),
    Limit(CertificateLimit),
}

impl From<::der::Error> for CertificateError {
    fn from(error: ::der::Error) -> Self {
        Self::Der(error)
    }
}

impl From<CertificateLimit> for CertificateError {
    fn from(limit: CertificateLimit) -> Self {
        Self::Limit(limit)
    }
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(error) => error.fmt(f),
            Self::Limit(limit) => limit.fmt(f),
        }
    }
}

impl error::Error for CertificateError {}

/// For tests: an error that is not `E` but whose `source()` is one, so a
/// chain can hold a parser error, or an unsupported signscope entry, below
/// another error.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Outer<E = Error>(pub(crate) E);

#[cfg(test)]
impl<E> fmt::Display for Outer<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outer")
    }
}

#[cfg(test)]
impl<E: error::Error + 'static> error::Error for Outer<E> {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        Some(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, Outer};
    use alloc::{format, string::ToString};

    // One list generates both an exhaustive match and the rows it tests, so a
    // new ErrorKind variant fails to compile until it is listed here.
    macro_rules! summaries {
        ($($kind:ident => $summary:literal,)*) => {
            #[allow(dead_code)]
            fn exhaustive(kind: ErrorKind) {
                match kind {
                    $(ErrorKind::$kind => {})*
                }
            }
            const ROWS: &[(ErrorKind, &str)] = &[$((ErrorKind::$kind, $summary)),*];
        };
    }
    summaries! {
        InvalidMsi => "invalid MSI/MSP structure",
        UnsignedMsi => "unsigned MSI/MSP",
        InvalidAppx => "invalid MSIX/AppX package",
        UnsupportedAppx => "unsupported MSIX/AppX package",
        UnsignedAppx => "unsigned MSIX/AppX package",
        InvalidPe => "invalid PE",
        InvalidPowershell => "invalid PowerShell script",
        UnsignedPowershell => "unsigned PowerShell script",
        InvalidWsh => "invalid WSH script",
        UnsignedWsh => "unsigned WSH script",
        UnsupportedWsfXml => "unsupported WSF XML",
        InvalidRdp => "invalid RDP file",
        UnsignedRdp => "unsigned RDP file",
        UnsupportedRdpScope => "unsupported RDP signscope",
        Unsigned => "unsigned PE",
        InvalidCab => "invalid CAB",
        UnsignedCab => "unsigned CAB",
        InvalidNavx => "invalid NAVX",
        UnsignedNavx => "unsigned NAVX",
        InvalidCertificateTable => "invalid certificate table",
        DuplicateCertificateEntry => "duplicate certificate table entry",
        MalformedCms => "malformed CMS",
        InspectionLimit => "inspection limit exceeded",
    }

    #[test]
    fn every_kind_has_a_distinct_summary_and_prints_each_cause_once() {
        for (index, (kind, summary)) in ROWS.iter().enumerate() {
            assert!(
                ROWS[..index].iter().all(|(k, s)| k != kind && s != summary),
                "duplicate row for {kind:?}"
            );
            let error = Error::new(
                *kind,
                anyhow::anyhow!("leaf cause").context("outer context"),
            );
            assert_eq!(error.kind(), *kind);
            assert_eq!(error.to_string(), *summary);
            let chain = format!("{error:#}");
            assert_eq!(chain, format!("{summary}: outer context: leaf cause"));
            crate::assert_causes_once(&error, &chain);
        }
    }

    /// A parser error under a context stays in the chain, so the context is
    /// kept in `{:#}` and in the sources, and the nested error's kind decides
    /// (CLI-T007). The outer error prints that kind's summary, so the nested
    /// one, at any depth, prints its cause instead (CLI-T011).
    #[test]
    fn a_context_above_a_nested_parser_error_is_kept() {
        let nested = Error::new(ErrorKind::UnsignedMsi, anyhow::anyhow!("leaf"));
        let error = Error::new(
            ErrorKind::InvalidMsi,
            anyhow::Error::from(nested).context("container"),
        );
        assert_eq!(error.kind(), ErrorKind::UnsignedMsi);
        assert_eq!(error.to_string(), "unsigned MSI/MSP");
        let chain = format!("{error:#}");
        assert_eq!(chain, "unsigned MSI/MSP: container: leaf");
        crate::assert_causes_once(&error, &chain);

        let cause = anyhow::anyhow!("leaf").context("above the leaf");
        let nested = Error::new(ErrorKind::UnsignedMsi, cause);
        let middle = anyhow::Error::from(nested)
            .context("inner")
            .context("middle");
        let middle = Error::new(ErrorKind::InvalidCab, middle);
        let error = Error::new(
            ErrorKind::InvalidMsi,
            anyhow::Error::from(middle).context("container"),
        );
        let chain = format!("{error:#}");
        assert_eq!(
            chain,
            "unsigned MSI/MSP: container: middle: inner: above the leaf: leaf"
        );
        crate::assert_causes_once(&error, &chain);
    }

    /// A parser error that is the outermost entry has nothing above it to
    /// keep, so it is returned as it is and its summary is not repeated.
    #[test]
    fn an_outermost_nested_parser_error_is_returned_as_it_is() {
        let nested = Error::new(ErrorKind::UnsignedCab, anyhow::anyhow!("leaf"));
        let error = Error::new(ErrorKind::InvalidCab, nested.into());
        assert_eq!(error.kind(), ErrorKind::UnsignedCab);
        let chain = format!("{error:#}");
        assert_eq!(chain, "unsigned CAB: leaf");
        crate::assert_causes_once(&error, &chain);
    }

    /// A parser error that is another error's `source()` is a chain entry, so
    /// its kind stands, as it does below a context, and its entry is found;
    /// `VerificationError::from_internal` takes its code from the same entry
    /// (CLI-T010). The chain keeps every layer. The parser error is not
    /// reached to be changed there, so its summary repeats; no parser builds
    /// that chain (CLI-T010).
    #[test]
    fn a_parser_error_that_is_another_errors_source_decides_the_kind() {
        let nested = Error::new(ErrorKind::UnsignedCab, anyhow::anyhow!("leaf"));
        let error = Error::new(
            ErrorKind::InvalidMsi,
            anyhow::Error::new(Outer(nested)).context("container"),
        );
        assert_eq!(error.kind(), ErrorKind::UnsignedCab);
        assert_eq!(error.to_string(), "unsigned CAB");
        let chain = format!("{error:#}");
        assert_eq!(chain, "unsigned CAB: container: outer: unsigned CAB: leaf");
        crate::assert_causes_once(&error, &chain);

        let scope = Error::new(
            ErrorKind::UnsupportedRdpScope,
            crate::parse::rdp::UnsupportedScope {
                entry: "Bogus Setting".into(),
            }
            .into(),
        );
        let error = Error::new(ErrorKind::InvalidRdp, anyhow::Error::new(Outer(scope)));
        assert_eq!(error.kind(), ErrorKind::UnsupportedRdpScope);
        assert_eq!(error.rdp_scope_entry(), Some("Bogus Setting"));
    }

    /// An unsupported signscope entry that is another error's `source()` is a
    /// chain entry, so it is found the way `kind()` finds a parser error:
    /// below contexts or not, below a source of a source, and inside a nested
    /// parser error that is itself a source (CLI-T010, CLI-T014).
    #[test]
    fn an_unsupported_scope_that_is_another_errors_source_keeps_its_entry() {
        fn entry() -> crate::parse::rdp::UnsupportedScope {
            crate::parse::rdp::UnsupportedScope {
                entry: "Bogus Setting".into(),
            }
        }
        let shapes: [fn() -> anyhow::Error; 4] = [
            || anyhow::Error::new(Outer(entry())),
            || anyhow::Error::new(Outer(entry())).context("signscope"),
            || anyhow::Error::new(Outer(Outer(entry()))).context("outer context"),
            || {
                let nested = Error::new(
                    ErrorKind::UnsupportedRdpScope,
                    anyhow::Error::new(Outer(entry())),
                );
                anyhow::Error::new(Outer(nested)).context("settings")
            },
        ];
        for shape in shapes {
            let error = Error::new(ErrorKind::UnsupportedRdpScope, shape());
            assert_eq!(error.kind(), ErrorKind::UnsupportedRdpScope);
            assert_eq!(error.rdp_scope_entry(), Some("Bogus Setting"));
        }
    }

    /// A duplicate WIN_CERTIFICATE (PE-008) is found as an unsupported scope
    /// entry is: at the root, below contexts, as another error's source, and
    /// inside a nested parser error that `Pe::signature()`'s
    /// `InvalidCertificateTable` wraps, whose kind then decides.
    #[test]
    fn a_duplicate_entry_that_is_another_errors_source_keeps_its_index() {
        fn entry() -> super::super::pe::DuplicateEntry {
            super::super::pe::DuplicateEntry { index: 1 }
        }
        let shapes: [fn() -> anyhow::Error; 3] = [
            || anyhow::Error::new(entry()),
            || anyhow::Error::new(Outer(entry())).context("table walk"),
            || anyhow::Error::new(Outer(Outer(entry()))).context("outer context"),
        ];
        for shape in shapes {
            let error = Error::new(ErrorKind::DuplicateCertificateEntry, shape());
            assert_eq!(error.kind(), ErrorKind::DuplicateCertificateEntry);
            assert_eq!(error.duplicate_certificate_entry(), Some(1));
            let nested = Error::new(ErrorKind::DuplicateCertificateEntry, shape());
            let wrapped = Error::new(
                ErrorKind::InvalidCertificateTable,
                anyhow::Error::new(Outer(nested)).context("certificate table"),
            );
            assert_eq!(wrapped.kind(), ErrorKind::DuplicateCertificateEntry);
            assert_eq!(wrapped.duplicate_certificate_entry(), Some(1));
            let nested = Error::new(ErrorKind::DuplicateCertificateEntry, shape());
            let below = Error::new(
                ErrorKind::InvalidCertificateTable,
                anyhow::Error::from(nested).context("certificate table"),
            );
            assert_eq!(below.duplicate_certificate_entry(), Some(1));
        }
    }

    /// The unsupported signscope entry of a nested parser error under a
    /// context is still found, since that error's kind decides.
    #[test]
    fn a_context_above_a_nested_scope_error_keeps_its_entry() {
        let nested = Error::new(
            ErrorKind::UnsupportedRdpScope,
            crate::parse::rdp::UnsupportedScope {
                entry: "Bogus Setting".into(),
            }
            .into(),
        );
        let error = Error::new(
            ErrorKind::InvalidRdp,
            anyhow::Error::from(nested).context("signscope"),
        );
        assert_eq!(error.kind(), ErrorKind::UnsupportedRdpScope);
        assert_eq!(error.rdp_scope_entry(), Some("Bogus Setting"));
        let error = Error::new(
            ErrorKind::InvalidRdp,
            anyhow::Error::from(error).context("settings"),
        );
        assert_eq!(error.rdp_scope_entry(), Some("Bogus Setting"));
    }
}
