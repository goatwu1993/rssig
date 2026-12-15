//! Named tests of the two `-parser` cases that still repeat another case
//! (TEST-T047 drops or repurposes them; this module goes when they do). Each
//! checks less than its twin's own test in `wsh.rs` or `rdp.rs`.
use super::support::*;

#[test]
fn wsh_independent_jsign_vbs_parser() {
    let output = run_fixture(
        "wsh-independent-jsign.vbs",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    assert_eq!(output.exit_code, 0);
    expect_success(&output);
    assert_eq!(output.json["results"][0]["format"], "vbscript_authenticode");
}

#[test]
fn rdp_bad_independent_setting_parser() {
    let output = run_fixture(
        "bad-rdp-independent-setting.rdp",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    assert_eq!(output.exit_code, 1);
    assert_eq!(
        output.json["results"][0]["error"]["code"],
        "invalid_signature"
    );
    assert_eq!(output.json["results"][0]["error"]["stage"], "cms");
}
