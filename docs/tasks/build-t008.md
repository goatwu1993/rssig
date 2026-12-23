# BUILD-T008 build: Build both packages, their tests and the no_std engine on the MSRV in CI

Task detail for **BUILD-T008** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PR #147 (BUILD-T005).

**Owner decision**, 2026-12-23, in the Claude conversation: "Build only, every
PR (Recommended)": "Nothing rssig accepts or rejects changes. Compiles both
packages, their tests and the no_std builds on 1.89; less than the task asks
(the task also runs tests). Pro: caught before merge, about 2 runner minutes
(estimate), in parallel. Con: tests are not run on 1.89." The answer is the
approval a CI change needs. The [release
checklist](../release.md#release-checklist), step 3, still runs the tests on
the MSRV by hand.

The job is the only check that catches a language feature
newer than the declared MSRV in our own code; the repository check and
Clippy's `incompatible_msrv` cover dependencies and standard-library APIs
([release support](../release.md#supported-toolchain)). It also builds, not
only type-checks, the engine for `thumbv7em-none-eabi`.

The job, under `jobs:` in `.github/workflows/ci.yml` (the action pins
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
      - name: Build both packages and their tests on the MSRV
        run: cargo test --locked --no-run
      - name: Build the engine without std on the MSRV
        run: |
          cargo build --locked -p rssig-engine --lib --no-default-features --target thumbv7em-none-eabi
          cargo build --locked -p rssig-engine --lib --no-default-features --features xml --target thumbv7em-none-eabi
          cargo build --locked -p rssig-engine --lib --no-default-features --features verify-core --target thumbv7em-none-eabi
```

When the MSRV changes, the toolchain here changes with `rust-version` in the
root `Cargo.toml` and [release support](../release.md#supported-toolchain).
The change that adds the job corrects that page, which says CI has none.
