# BUILD-T008 build: Add an MSRV CI job (owner decision)

Task detail for **BUILD-T008** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PR #147 (BUILD-T005).

The owner reserved CI changes for themselves (2026-12-01, in the Claude
conversation), so BUILD-T005 measured the MSRV by hand and proposes this job
instead of adding it. It is the only check that catches a language feature
newer than the declared MSRV in our own code; the repository check and
Clippy's `incompatible_msrv` cover dependencies and standard-library APIs
([release support](../release.md#supported-toolchain)). It also builds, not
only type-checks, the engine for `thumbv7em-none-eabi`.

Proposed job, under `jobs:` in `.github/workflows/ci.yml` (the action pins
are those `ci.yml` uses):

```yaml
  msrv:
    name: MSRV (1.89)
    runs-on: ubuntu-latest
    timeout-minutes: 20
    env:
      CARGO_TERM_COLOR: always
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Install the MSRV toolchain and a target without std
        uses: dtolnay/rust-toolchain@b725eda525362e7cf34af9a7243cac1e3f01a7ec # stable
        with:
          toolchain: "1.89.0"
          targets: thumbv7em-none-eabi
      - name: Build and test both packages on the MSRV
        run: cargo test --locked
      - name: Build the engine without std on the MSRV
        run: |
          cargo build --locked -p rssig-engine --lib --no-default-features --target thumbv7em-none-eabi
          cargo build --locked -p rssig-engine --lib --no-default-features --features xml --target thumbv7em-none-eabi
          cargo build --locked -p rssig-engine --lib --no-default-features --features verify-core --target thumbv7em-none-eabi
      - name: Test shared verification on the MSRV
        run: cargo test --locked -p rssig-engine --no-default-features --features verify-core
```

When the MSRV changes, the toolchain here changes with `rust-version` in the
root `Cargo.toml` and [release support](../release.md#supported-toolchain).
