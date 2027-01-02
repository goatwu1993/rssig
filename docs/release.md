# Release support

What a release of rssig supports and ships, and how one is made. rssig is
pre-release (0.x) and unpublished:
nothing is on crates.io, and the releases, 0.2.0 (BUILD-T007), 0.3.0,
0.4.0 and 0.5.0, are tagged on GitHub only, with source and no binaries. Nothing here claims Windows
policy parity ([boundaries](boundaries.md)).

## Supported toolchain

The minimum supported Rust version (MSRV) is **1.89**, declared once as
`[workspace.package] rust-version` in the root `Cargo.toml` and inherited by
both packages. Cargo refuses to build either package on an older toolchain.

It was measured, not estimated, on 2026-12-01 against the committed
`Cargo.lock`, on x86_64 Linux with rustup toolchains:

| Toolchain | `cargo build --locked --workspace --all-targets` | `cargo test --locked` | engine `verify-core` no_std (`thumbv7em-none-eabi`) |
| --- | --- | --- | --- |
| 1.89.0 | passes | passes (both packages) | builds with no features, `xml` and `verify-core`; `cargo test -p rssig-engine --no-default-features --features verify-core` passes |
| 1.88.0 | fails: `uuid@1.29.0 requires rustc 1.89.0` | not reached | not reached |

The 1.89.0 row was measured again for 0.3.0 on 2026-12-15 (`main` e5c802f),
for 0.4.0 on 2026-12-31 (`main` e60023a4) and for 0.5.0 on 2027-01-02 (`main`
ef2d00b9), on x86_64 Linux with the release's changes: every cell passes as above, the `thumbv7em-none-eabi` builds included.

1.88 is not only refused by the declaration: with `--ignore-rust-version`,
`uuid` 1.29 (through `cfb`, the engine's `msi` feature) fails to compile there
(`eq_ignore_ascii_case` is not yet stable as a `const fn`). The highest
`rust-version` any locked dependency declares is that same 1.89, so the
dependency floor and the measured MSRV agree today. The edition (2024) alone
needs 1.85.

How it stays true:

- `tests/repository.rs` (`release::no_locked_dependency_requires_a_newer_rust_than_the_declared_msrv`)
  reads `cargo metadata --locked --all-features` for the host and
  `thumbv7em-none-eabi` and fails if a locked dependency, with every feature of both packages and every
  dev-dependency, declares a newer
  `rust-version` than the workspace, or a package declares another value than
  the root package's (only workspace members are held to equality). CI's
  `verify` jobs run it on Linux and, daily and when started by hand, on macOS,
  so each platform's own dependencies (such as `security-framework` on macOS)
  are judged where they are built;
  every run also judges `thumbv7em-none-eabi`'s. "Host" is Cargo's host
  (`cargo -vV`), not a `--target` the tests are cross-built for; other
  targets' own dependencies are not judged.
- Clippy's `incompatible_msrv` lint, which `make lint` denies, reports a use of
  a standard-library API stabilized after the declared version.
- Resolver 3 (`resolver = "3"`) prefers, on `cargo update`, dependency versions
  whose `rust-version` the workspace's allows.
- Neither sees our own code using a newer **language** feature. Only a build on
  the MSRV toolchain does: CI's `msrv` job, on every pull request and push to
  main (`tests/repository/ci.rs`,
  `the_msrv_job_builds_on_the_declared_rust_version`, holds what it builds and
  on which toolchain). The owner chose a build without a test run (2026-12-23,
  "Build only, every PR"), so the [release checklist](#release-checklist) runs
  the tests on the MSRV by hand. The job does not compile doctests, macOS-only
  code, a reduced feature set with std, the release profile or the detached
  crates.

Pre-1.0 MSRV policy: the MSRV may rise in any 0.x release, never silently. A
change that raises it measures the new value as above, updates `rust-version`,
the `msrv` job and this section, and says why in its merge message (a dependency or a
language feature it needs). It is not raised only to follow the latest stable
release. Lowering it needs the same measurement. A policy for after 1.0 is
part of the 1.0 gate.

Fuzzing (`fuzz/`) needs nightly and is outside the MSRV ([fuzzing](fuzzing.md)).

## Targets

| Target | Status | Where |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | **tested at runtime** | CI `verify` (ubuntu-latest): `cargo test --locked` for both packages with default features (the "default" rows below); `library-features` and `verification-features`: every other combination below but `rssig` with none; `lint`, `lint-sets`, `package` and `coverage` |
| `aarch64-apple-darwin` | **tested at runtime** | CI `verify` (macos-latest, Apple silicon), daily and when started by hand: `cargo test --locked` with default features only. Every push to main and pull request: CI `lint` runs Clippy for this target on both packages with all targets, from Linux (no linking or running) |
| `thumbv7em-none-eabi` | **compiled only** | CI `library-features`: Clippy type-checks the engine library without std, with no features, `xml` and `verify-core` (no code generation or linking); CI `msrv` builds it on the MSRV with those three sets (code generation, no linking). `make package-check` builds the packaged engine for it with its no_std sets (code generation, no linking; [packaged crates](testing.md#packaged-crates)) where the target is installed; CI's `package` job does not install it and skips them. Nothing runs there; it shows the no_std build has no `std` or host dependency |
| `x86_64-apple-darwin`, `aarch64-unknown-linux-gnu`, `*-linux-musl` and any other Unix | **untested** | Expected to build (pure Rust; the only target-specific code is OS-root enumeration through `rustls-native-certs`, the CLI's Unix `O_NONBLOCK` input open, and the binary's startup probe of stdout, `src/startup.rs`, compiled for Linux and macOS only, so that on another Unix a closed stdout is not found, CLI-T020 in [TODO](../TODO.md)), never built or run in CI |
| Windows | **untested, not a goal** | rssig verifies Windows formats on macOS and Linux; a Windows build is not attempted |

## Feature combinations

Features are additive. The CI jobs `library-features` and
`verification-features` (Linux; the second has the engine's `verify` and
`retrieval`) build and test each package alone (`-p`), so the other package's
feature requests do not unify into it:

| Package | Features (`--no-default-features --features ...`) | Built how |
| --- | --- | --- |
| `rssig-engine` | none, `xml` | tested (host) and type-checked by Clippy for `thumbv7em-none-eabi` |
| `rssig-engine` | `verify-core` | tested (host) and type-checked by Clippy for `thumbv7em-none-eabi` |
| `rssig-engine` | `std`, `msi`, `appx`, `verify`, `retrieval` | tested (host) |
| `rssig-engine` | `msi,appx` | Clippy, all targets |
| `rssig-engine` | default (`verify`) | tested alone on Linux (`verification-features`, `--features verify`); the workspace `cargo test --locked` on Linux and macOS tests it merged with the application's features (`retrieval` through `crl-fetch`) |
| `rssig` | `crl-fetch`, `system-roots`, `cli` | tested (host), each alone |
| `rssig` | default (`cli`, `system-roots`) | tested on Linux and macOS; the release binary's feature set |
| `rssig` | none | **not built**: a library with neither default collaborator compiles in principle but no job builds it |

Every test target enables the engine's test-only `revocation-crosscheck`,
`path-differential` and `crl-differential` through a dev-dependency, and the
engine's test targets its test-only `chain-harness` too; no product build
does. Build a product binary without `--all-targets`: with it Cargo unifies
those features into the binary it builds, a release one too.
`path-differential` (PATH-T028) runs webpki beside rssig's own path
builder, the one production uses (PATH-T029), on every search and every root
loaded, and `crl-differential` (CRL-T093) beside rssig's own CRL reader on
every CRL it reads; each panics on a difference
([testing](testing.md#path-differential),
[testing](testing.md#crl-differential)). Those three features enable webpki,
an optional dependency no product build compiles, and no other feature, and
have an effect only with `verify-core`. `fuzz/` builds the engine with
`verify,retrieval,fuzzing,chain-harness,path-differential,crl-differential`
and `rssig` with `crl-fetch`, on nightly; no other build enables the engine's
fuzzing-only `fuzzing`. `limbo/` and `pkits/` build the engine with
`verify,chain-harness,path-differential,crl-differential`, on stable (`make limbo-lint` and
`make pkits-lint`, parts of `make lint`).

## Packaged crates

`cargo package --list` lists exactly what a published crate would contain.
Each package's `include` (in its `Cargo.toml`) is an allowlist:

| Crate | Ships | Excludes |
| --- | --- | --- |
| `rssig` | `src/**/*.rs` (the CLI, `HttpCrlSource`, OS roots, the binary) except test module files and trees, `README.md`, `LICENSE`, `NOTICE` | `tests/` (CLI tests, `cases.json`, fixtures, the manifest), `docs/`, `engine/` (its own crate), `fuzz/`, `AGENTS.md`, `TODO.md`, `scopes.yml`, `Makefile`, `.claude/`, `.github/` |
| `rssig-engine` | `src/**/*.rs` except test module files and trees, `LICENSE`, `NOTICE` | `src/tests.rs` and `src/tests/` (the fixture generators and the deterministic test-only keys they derive) and any `tests.rs` or `tests/` deeper under `src/`, `tests/` (engine integration tests) |

Cargo adds `Cargo.toml` (normalized), `Cargo.toml.orig`, `Cargo.lock` and,
from a git checkout, `.cargo_vcs_info.json` to each. Both `include` lists take
only `.rs` files under `src/`, and none under a hidden name (a file or
directory starting with `.`, such as `._name.rs` or an editor's folder, or a
backup directory ending in `~`) or a
test module file or tree (`tests.rs`, `tests/`, at any depth). Cargo lists
untracked files too, so without this a key, data file or by-product left in a
checkout would ship. Inline `#[cfg(test)] mod tests { .. }` blocks inside a
source file do ship, as part of that file; no product build compiles them.

What no release artifact contains:

- **Fixtures and their signing keys.** The repository commits no private key:
  generated fixtures are signed by public, deterministic test-only keys that
  the generators in the engine's `src/tests/` derive in memory
  ([fixtures](testing.md#fixtures)). Neither that tree nor `tests/fixtures/`
  is packaged. Packaged sources still name fixtures in two places that no
  product build compiles: unit tests under `#[cfg(test)]` and the engine's doc
  examples, which `include_bytes!` files from `../tests/fixtures`. Neither a
  packaged library nor the release binary includes them, and `make
  package-check` builds each packaged crate from its own files with the
  default features, and the engine again with every feature (test-only ones
  included) and under each reduced feature set, on the host and, where the
  target is installed, for `thumbv7em-none-eabi` (the sets in
  `scripts/package-features.txt`, tabled in [packaged
  crates](testing.md#packaged-crates)), and fails if any of those builds reads
  one. The doc examples, like the tests, run only from the repository; `cargo
  test --doc` on an unpacked crate fails to find those fixtures.
- **Reference clones.** The read-only clones at the repository root
  (`.gitignore`, "Reference clones") are untracked, excluded from the
  workspace, and outside both allowlists.

`tests/repository.rs` (`release::packaged_crates_ship_only_sources_and_licence_files`)
runs `cargo package --list` for both crates and fails on any file but a Rust
source under `src/` outside the test tree, the licence files, the
application's README and Cargo's own files. `make package-check` (CI
`package`) builds each packaged crate; a consumer build, depending on the
crates from a registry rather than a path, is possible only once they are
published.

The GitHub source archive of a tag is the repository at that tag, fixtures
included, like any clone; it is not an rssig release artifact.

## Versioning before 1.0

rssig follows Cargo's semver rules for 0.x versions and nothing more:

- Any public interface may change incompatibly in any release, without a
  deprecation period or compatibility shim: the library API of both crates,
  CLI arguments and exit codes, the JSON result schema and error codes,
  `tests/cases.json` and its schema, and the fixture manifest.
- A release with an incompatible change raises the minor version (0.2 to 0.3);
  a patch release (0.3.0 to 0.3.1) changes no public interface incompatibly.
  An MSRV rise is not counted as incompatible before 1.0, but is named in the
  release's section of
  [From one version to the next](compatibility.md#from-one-version-to-the-next).
- Every incompatible change is documented in the change that makes it: library
  changes under [library migration notes](library.md#migration-notes), and the
  specification and documentation it touches.
- What counts as additive for the JSON result and schema (new members,
  vocabulary values, absent versus `null`, schema versions) and what 1.0 will
  freeze are in [result and schema compatibility](compatibility.md#how-rssig-changes);
  until 1.0 a consumer pins the exact version it was written against.
  Supported versions and vulnerability reporting are in
  [SECURITY.md](../SECURITY.md) (DOC-T008, PR #145).
- 0.2.0 (BUILD-T007), 0.3.0, 0.4.0 and 0.5.0 are tagged on GitHub only, with no binaries; binaries
  (BUILD-T009) and publishing to crates.io are later decisions. Install one with
  `cargo install --locked --git https://github.com/goatwu1993/rssig --tag v<version> rssig`.

## Before 1.0.0

The owner reviews every Observed entry and every call made without asking, and
AGENTS.md's rule that contracts change directly ends (DOC-T012).

## Release checklist

[release-please](https://github.com/googleapis/release-please-action) cuts a
release (owner, 2026-12-31, BUILD-T076). Each push to `main` starts
`.github/workflows/release-please.yml`, which keeps one pull request open,
"build: release <version>": it holds the version in every place
`release-please-config.json` names, and the changelog's section, one line for
each commit since the last release. Its merge is the release: the workflow then
makes the tag `v<version>` and the GitHub release. The owner merges it.

It needs the repository's setting "Allow GitHub Actions to create and approve
pull requests" (Settings, Actions, General). The pull request is the GitHub
bot's, so GitHub holds its checks until someone who can write to the repository
presses "Approve workflows to run"
([GitHub](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs)).

Never write the version or a changelog line by hand. For another version than
the one it proposes, put `Release-As: <version>` at the end of a commit's message.

Two pull requests make a release. The release task's own comes first, and is not split: steps 1
and 2 are done in it, and what they measure is written down in it. Before it
merges every other required task of the milestone is done (`make status`), its
line on the scheduled fuzz runs ends in "none to handle", and each exit criterion
of the release task's document, which the merge deletes, is met. The bot's
pull request then changes the version and the changelog alone; steps 3 to 5 are
of it.

Steps 3 to 5 are the coordinating session's
([coordinate-release](../.claude/skills/coordinate-release/SKILL.md), "The last steps of a release"). What else may
merge from the release task's draft to the tag is in
[pr-maintenance](../.claude/skills/pr-maintenance/SKILL.md), "Merge".

1. **Migration.** Write the release's section in
   [From one version to the next](compatibility.md#from-one-version-to-the-next):
   every incompatible change (not additive by
   [compatibility](compatibility.md#how-rssig-changes)) and MSRV change, by
   surface (JSON result, verdicts, CLI, library, the cases and their schema).
   Read them from the squash-merge messages since the previous release's commit
   (`git log --first-parent --format='%s%n%n%b' <commit>..HEAD`), the
   [library migration notes](library.md#migration-notes) and, for cases added,
   renamed or removed, `git diff <commit> -- tests/cases.json`, and check
   that each library change has its migration note.
   release-please raises the minor version for a `feat` title alone. With an
   incompatible change and a patch version proposed, the release task's commit
   says `Release-As: 0.<next minor>.0`.
2. **Checks.** `cargo test --locked`, `make lint`, `make package-check`,
   `cargo package --list` for both crates (as above), and the measurement of
   [Supported toolchain](#supported-toolchain) on the MSRV toolchain:
   `cargo +1.89.0 test --locked`, the engine's `thumbv7em-none-eabi` builds
   with no features, `xml` and `verify-core`, and
   `cargo +1.89.0 test --locked -p rssig-engine --no-default-features --features verify-core`.
   Then verify the real signed files of
   [Runs over real signed files](#runs-over-real-signed-files) with its commands
   and add the result to its list. A file that verified for the last release and
   does not now is a finding, handled before the merge.
   CI runs the tests and `make lint` again on the bot's pull request, once its
   runs are approved.
3. **macOS run.** Start the `Rust verification` workflow by hand on the head of
   the bot's pull request
   (`gh workflow run ci.yml --ref release-please--branches--main--components--rssig`)
   and see `Verify (macos-latest)` pass before the merge: no pull request runs
   it. A push to `main` moves that head: after one, this run and step 4's start
   again on the new head, whose own checks may need the owner's approval again. A macOS job cancelled with no steps
   never got a runner and tested nothing: run it again. One cancelled after 20
   minutes timed out: read its log.
4. **Fuzz run.** Start the `Fuzz` workflow by hand on the same head
   (`gh workflow run fuzz.yml --ref release-please--branches--main--components--rssig -f seconds=300`), and see it
   pass before the merge: no pull request or push is fuzzed (BUILD-T048), so the
   last merges may have met no fuzz run. 300 seconds a target is five times a
   six-hourly run's. A target that crashes, leaks, hangs or runs out of memory
   is a finding, handled before the merge ([fuzzing](fuzzing.md#handling-a-finding)):
   a second run that passes does not clear it, since it can start without the
   input that failed. A `crash-`, `timeout-` or `oom-` file in the `-shrink`
   artifact of a run that passes is a finding too.
   For the same reason this run can pass over what an earlier one found: look
   through the workflow's runs on `main` since the last release, under the
   repository's Actions tab, for those that failed and those that passed with a
   `-shrink` artifact, and handle each finding that no merge has fixed. An
   artifact is kept for 14 days; of an older run, read the logs of the steps that
   fuzz and shrink, which name each file written (`Test unit written to`).
   A target that does not build was not fuzzed, nor was any target when the job
   fails before the step that fuzzes: read the log, fix the cause (the nightly toolchain, which is
   not pinned, can be one) and start the run again.
5. **Merge.** With every check of the bot's pull request green, the owner merges it. See the `Release please` run on
   its commit pass, and `git ls-remote --tags origin` list `v<version>`. Leave the
   branch that ends in `--release-notes` until then: a changelog too long for a
   pull request's description is read back from it.
6. **Artifacts** (only when binaries are distributed; BUILD-T009 decides). For
   each runtime-tested target, build reproducibly (below), archive
   `rssig-<version>-<target>.tar.gz` holding the binary, `README.md`,
   `LICENSE` and `NOTICE`, and record `sha256sum rssig-*.tar.gz > SHA256SUMS`.
   These commands assume GNU tar and coreutils; on macOS use `gtar` (Homebrew
   `gnu-tar`) and `shasum -a 256`, which writes the same format.
   Attach the archives and `SHA256SUMS` to the GitHub release.
7. **Crates.** Only once publishing is decided (not for 0.2.0 to 0.5.0):
   `cargo publish -p rssig-engine`, then `-p rssig`. Before the first publish, add `repository` and `documentation`
   to both manifests (`cargo package` warns that they are missing).

### Reproducible artifacts

A release binary depends on the toolchain, the lockfile, the flags and the
paths it is built from. To make one that another builder can reproduce
byte for byte:

```sh
git checkout v<version>
rustup toolchain install <pinned stable version> --profile minimal
RUSTFLAGS="--remap-path-prefix=$PWD=/rssig --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
  cargo +<pinned> build --release --locked --target <target>
```

- `--locked` builds the committed `Cargo.lock`; the pinned toolchain is named
  in the release notes.
- `--remap-path-prefix` removes the checkout and Cargo-home paths that panic
  locations and debug information would otherwise embed. The release profile
  already strips symbols (`strip = true`) and uses `lto = true`.
- rustc embeds no build time; set `SOURCE_DATE_EPOCH` to the tag's commit time
  (`git log -1 --format=%ct`) for the archive, and fix every recorded
  attribute: `chmod 0755` the directory and binary and `chmod 0644` the other
  files first, then `tar --format=gnu --mtime=@$SOURCE_DATE_EPOCH --sort=name
  --owner=0 --group=0 --numeric-owner`, then `gzip -n`, so neither the umask
  nor the checkout's permissions reach the digest.
- `RUSTFLAGS` is split on whitespace, so neither path may contain any; a
  builder whose paths do passes the same flags through
  `CARGO_ENCODED_RUSTFLAGS`, separated by the 0x1f byte.
- Verify: build twice, from checkouts at two different paths, and compare
  the SHA-256 digests of the binaries and of the archives.

Measured on 2026-12-01 on x86_64 Linux with Rust 1.97.0 at `main` 46559a6:
the command above with `--target x86_64-unknown-linux-gnu`, run in two
worktrees at different paths, each with its default target directory inside
the checkout (so build-script output under `target/` is remapped too), gave
the same SHA-256 for `rssig`, and the binary's strings name neither checkout
path. Keep the target directory inside the checkout, or add a
`--remap-path-prefix` for it. Its only `PRIVATE KEY` text is the PEM section
label `rustls-pki-types` recognizes, not key material. macOS and other Linux
hosts are not measured; the BUILD-T009 job would measure each released target
on every release.

## Runs over real signed files

Each run is over Microsoft.Web.WebView2 1.0.4370.26 (not committed;
proprietary) with `--fetch-crls`.

- 0.2.0, on 2026-12-03, with the Microsoft roots: 22 of the 50 signed `.dll`
  and `.exe` files verify.
- 0.3.0, on 2026-12-15, with the Microsoft Root Certificate Authority 2001,
  2010 and 2011 roots: 49 of the 50, and both `.winmd` files, verify with no
  option. `tools/wv2winrt/System.Numerics.Vectors.dll` is `weak_algorithm`
  without `--allow-sha1`; with it and `--allow-countersignature-content-type`
  it is `certificate_chain_invalid`, since its chain carries SHA-1 signatures
  (POLICY-T011).
- 0.4.0, on 2026-12-31, with the same roots: the same 49 of the 50 and both
  `.winmd` files, and the same results for `System.Numerics.Vectors.dll`.
- 0.5.0, on 2027-01-02, with the same roots: the same again.

```sh
v=1.0.4370.26 p=microsoft.web.webview2
curl -fsSO "https://api.nuget.org/v3-flatcontainer/$p/$v/$p.$v.nupkg"
unzip -q "$p.$v.nupkg" -d webview2
for f in MicrosoftRootCert MicRooCerAut_2010-06-23 MicRooCerAut2011_2011_03_22; do
  curl -fsSO "http://crl.microsoft.com/pki/certs/$f.crt"
  openssl x509 -inform DER -in "$f.crt" -noout -fingerprint -sha256 | tr -d : | tr A-F a-f
  openssl x509 -inform DER -in "$f.crt" >> microsoft-roots.pem
done
find webview2 -type f \( -name '*.dll' -o -name '*.exe' -o -name '*.winmd' \) -print0 |
  xargs -0 rssig verify --no-system-roots --roots microsoft-roots.pem --fetch-crls
```

The package's SHA-256 is
`1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4`; two of its
`.dll` and `.exe` files are not signed. The roots come over HTTP: compare the SHA-256 of
each before use.

| Root | SHA-256 |
| --- | --- |
| 2001 | `885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077` |
| 2010 | `df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e` |
| 2011 | `847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61` |

### A file through a catalog of Microsoft

PowerShell 7.5.0 (not committed) has a module with a catalog of its scripts, which are signed themselves too. On
2027-01-01, and again for 0.5.0 on 2027-01-02, with the roots above, its three scripts verify through it, each by
`digests.file`:

```sh
v=7.5.0 m=tools/net9.0/any/win/Modules/Microsoft.PowerShell.Archive
curl -fsSO "https://api.nuget.org/v3-flatcontainer/powershell/$v/powershell.$v.nupkg"
unzip -q "powershell.$v.nupkg" "$m/*" -d powershell
find "powershell/$m" -name '*.ps*1' -print0 |
  xargs -0 rssig verify --no-system-roots --roots microsoft-roots.pem --fetch-crls \
    --catalog "powershell/$m/Microsoft.PowerShell.Archive.cat"
```

The package's SHA-256 is
`4e15ec9bd4247e2a12fe9fea631eecf88cdd8397ebdd224330aa86bcddae1857`,
and the catalog's
`80ff18a0f1da3c8de428effe7e8f70d3233be546a45d7195a19379aefde81c47`.

## Proposed CI jobs

Which change to `.github/workflows/` is asked first is in the
[owner-question](../.claude/skills/owner-question/SKILL.md) skill, "What is
asked first" (owner, 2026-12-23 and 2026-12-24, DOC-T030).

The artifacts job (BUILD-T009) would keep the claims above true. It is the
owner's to decide, since it needs `contents: write`. The exact YAML is in its
task document, [build-t009.md](tasks/build-t009.md).

- **Release artifacts** (BUILD-T009): after the tag, build the
  runtime-tested targets as in [Reproducible artifacts](#reproducible-artifacts),
  twice from different paths, fail if the digests differ, and upload the
  archives and `SHA256SUMS`.
