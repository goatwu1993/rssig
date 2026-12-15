//! What `VerificationError::detail` and `CrlSourceError::detail` accept as a
//! value (LIB-T028, LIB-T030).
//!
//! A detail converts to a [`Value`] infallibly (LIB-T023) and is never `null`:
//! the accepted types are those that convert to something other than `null`,
//! so an `Option`, `()` or a `Vec` or slice of either is a compile error, not
//! a `null` written at run time. A detail that may be absent is recorded
//! with `VerificationError::detail_if_some`, which leaves the member out.
//! `CrlSourceError::detail` takes the same trait and has its own
//! `detail_if_some` (LIB-T030), so neither API records an `Option` as `null`,
//! and no `Option` reaches a `VerificationError` or `CrlRetrievalReport`
//! through a source error. The trait is sealed, so the accepted set changes
//! only here.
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
//! caller's own JSON, which the type check cannot see into, so both `detail`s
//! strip its `null`s when they record it (LIB-T031): a `Value` that is `null`
//! leaves the member out, and an object member or array element that is `null`
//! is dropped at any depth (an array's later elements move up, and a container
//! left empty stays). A `null` a `CrlSource` writes straight into a
//! `CrlSourceError`'s public `details` is dropped when the engine reports that
//! error; only a direct write to a `VerificationError`'s own public `details`
//! can still hold one, which the spec runner's null check (TEST-T039) catches
//! where a case reaches it. The `compile_fail` examples only say that the
//! compile fails (rustdoc does not check the error code on stable); the set,
//! accepted and refused, is pinned by `detail_accepts_exactly_the_non_null_types` in
//! `engine/tests/library_stability.rs`.

use crate::domain::{
    CertificateReport, CrlRetrievalReport, DigestReport, DistinguishedName, ErrorCode, Stage,
    VerificationError,
};
use alloc::{borrow::Cow, collections::BTreeMap, string::String, vec::Vec};
use serde_json::Value;

mod sealed {
    pub trait Sealed {}
}

/// A value `VerificationError::detail` or `CrlSourceError::detail` records. It converts to a [`Value`]
/// that is not `null`, except JSON the caller built as a `Value`, whose `null`s
/// the `detail`s then drop (see the module documentation); the trait is sealed.
pub trait DetailValue: Into<Value> + sealed::Sealed {}

/// Record `value` under `key`, the one place both errors' `detail` write
/// (LIB-T031): JSON `null` is left out, never written. A `value` that is
/// `null` itself leaves `details` unchanged, as `detail_if_some(None)` does;
/// an object member or array element that is `null` is dropped, at any depth,
/// and a container that is left empty stays (`{"a": null}` is `{}`, `[null]`
/// is `[]`). The walk keeps its own stack, so stripping a `Value` nested as
/// deep as a caller can build one (the parser stops at 128, a builder does
/// not) takes no thread stack, as `detail` is infallible. Cloning, serializing
/// and dropping such a value still recurse, as for any `serde_json::Value`.
pub(crate) fn record(details: &mut BTreeMap<String, Value>, key: String, mut value: Value) {
    if value.is_null() {
        return;
    }
    let mut pending = Vec::new();
    if matches!(value, Value::Array(_) | Value::Object(_)) {
        pending.push(&mut value);
    }
    while let Some(next) = pending.pop() {
        match next {
            Value::Array(items) => {
                items.retain(|item| !item.is_null());
                pending.extend(items.iter_mut());
            }
            Value::Object(members) => {
                members.retain(|_, member| !member.is_null());
                pending.extend(members.values_mut());
            }
            _ => {}
        }
    }
    details.insert(key, value);
}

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
