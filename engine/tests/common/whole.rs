//! The whole of what a verify function returns, for a test that holds two
//! results equal: what the answer prints of it, an accepted file's with
//! every certificate and CRL it can list, and every field the result holds
//! as `Debug` writes them, a certificate and a CRL by its SHA-256. An answer
//! leaves out what only the objects give (a path's purpose, the certificates
//! a SignedData carries beside those listed once), which the second covers.

use rssig_engine::{Include, Rejection, Verification};
use serde_json::Value;

/// A result that can be compared whole.
pub trait Whole {
    /// The answer as JSON, and the result's fields as `Debug` writes them.
    fn whole(&self) -> (Value, String);
}

impl Whole for Verification {
    fn whole(&self) -> (Value, String) {
        let everything = Include::none().certificates(true).crls(true);
        let answer = serde_json::to_value(self.answer(everything)).unwrap();
        (answer, format!("{self:?}"))
    }
}

impl Whole for Rejection {
    fn whole(&self) -> (Value, String) {
        let answer = serde_json::to_value(self.answer()).unwrap();
        (answer, format!("{self:?}"))
    }
}
