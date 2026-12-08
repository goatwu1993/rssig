//! The test-only oracles must be compiled into the engine's unit tests: a
//! silently missing one would leave its subject without a backstop. The
//! revocation cross-check (CRL-T011) is required in debug test builds;
//! release test runs compile it out by design. The path differential
//! (PATH-T028) and the CRL differential (CRL-T093) are required in every
//! test build, debug and release.

#[cfg(all(debug_assertions, not(feature = "revocation-crosscheck")))]
compile_error!(
    "the self dev-dependency in engine/Cargo.toml must enable `revocation-crosscheck` for debug tests"
);

// The path differential (PATH-T028) must be compiled into every test build,
// debug or release, so that every search the tests make is compared.
#[cfg(not(feature = "path-differential"))]
compile_error!(
    "the self dev-dependency in engine/Cargo.toml must enable `path-differential` for tests"
);

// The CRL differential (CRL-T093) must be compiled into every test build,
// debug or release, so that every CRL the tests read is compared.
#[cfg(not(feature = "crl-differential"))]
compile_error!(
    "the self dev-dependency in engine/Cargo.toml must enable `crl-differential` for tests"
);
