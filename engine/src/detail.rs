//! What `VerificationError::detail` and `CrlSourceError::detail` accept as a
//! value (LIB-T028, LIB-T030).
//!
//! A detail converts to a [`Value`] infallibly (LIB-T023) and, apart from JSON
//! a caller builds as a [`Value`] (below), is never `null`: the accepted types
//! are those that convert to something other than `null`, so an `Option`, `()`
//! or a `Vec` or slice of either is a compile error,
//! not a `null` written at run time. A detail that may be absent is recorded
//! with `VerificationError::detail_if_some`, which leaves the member out.
//! `CrlSourceError::detail` takes the same trait and has its own
//! `detail_if_some` (LIB-T030), so neither API records an `Option` as `null`,
//! and no `Option` reaches a `VerificationError` or `CrlRetrievalReport`
//! through a source error (a `Value::Null` or a direct write to its public
//! `details` still can). The trait is sealed, so the accepted set changes only here.
//!
//! ```compile_fail,E0277
//! use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
//! // A `Vec` of `Option`s would write `null` elements.
//! VerificationError::new(ErrorCode::InternalError, Stage::Input, "x")
//!     .detail("absent", vec![None::<&str>]);
//! ```
//!
//! ```compile_fail,E0277
//! use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
//! VerificationError::new(ErrorCode::InternalError, Stage::Input, "x").detail("unit", ());
//! ```
//!
//! ```compile_fail,E0277
//! use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
//! // serde_json writes `null` for a NaN or infinite float.
//! VerificationError::new(ErrorCode::InternalError, Stage::Input, "x").detail("ratio", f64::NAN);
//! ```
//!
//! A [`Value`], a [`serde_json::Map`] and a `Vec` or slice of `Value`s are the
//! caller's own JSON: one holding `Value::Null` or `json!(null)` is not seen
//! by the type check, and the spec runner's null check (TEST-T039) is what
//! catches it. The `compile_fail` examples only say that the compile fails
//! (rustdoc does not check the error code on stable); the set, accepted and
//! refused, is pinned by `detail_accepts_exactly_the_non_null_types` in
//! `engine/tests/library_stability.rs`.

use crate::domain::{
    CertificateReport, CrlRetrievalReport, DigestReport, DistinguishedName, ErrorCode, Stage,
    VerificationError,
};
use alloc::{borrow::Cow, string::String, vec::Vec};
use serde_json::Value;

mod sealed {
    pub trait Sealed {}
}

/// A value `VerificationError::detail` or `CrlSourceError::detail` records. It converts to a [`Value`]
/// that is not `null`, except JSON the caller built as a `Value` (see the
/// module documentation); the trait is sealed.
pub trait DetailValue: Into<Value> + sealed::Sealed {}

macro_rules! detail_values {
    ($($ty:ty),* $(,)?) => {$(
        impl sealed::Sealed for $ty {}
        impl DetailValue for $ty {}
    )*};
}

detail_values!(
    Value,
    &str,
    String,
    Cow<'_, str>,
    bool,
    i8,
    i16,
    i32,
    i64,
    isize,
    u8,
    u16,
    u32,
    u64,
    usize,
    serde_json::Map<String, Value>,
    serde_json::Number,
    ErrorCode,
    &ErrorCode,
    Stage,
    &Stage,
    CertificateReport,
    &CertificateReport,
    DigestReport,
    &DigestReport,
    DistinguishedName,
    &DistinguishedName,
    CrlRetrievalReport,
    &CrlRetrievalReport,
    VerificationError,
    &VerificationError,
);

impl<T: DetailValue> sealed::Sealed for Vec<T> {}
impl<T: DetailValue> DetailValue for Vec<T> {}
impl<T: DetailValue + Clone> sealed::Sealed for &[T] {}
impl<T: DetailValue + Clone> DetailValue for &[T] {}
