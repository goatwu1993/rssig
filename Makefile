CARGO ?= cargo

# Bare `make` runs the tests, as it did before `help` became the first rule
# (tests/repository/cycle.rs, `bare_make_runs_the_tests`).
.DEFAULT_GOAL := test

# This file, for `make help`: MAKEFILES, when set, comes first in MAKEFILE_LIST.
HELP_FILE := $(lastword $(MAKEFILE_LIST))

# Homebrew Rust needs Homebrew LLVM tools; rustup toolchains use their own.
# Explicit environment/command-line overrides take precedence.
ifneq (,$(findstring Homebrew,$(shell rustc --version 2>/dev/null)))
RSSIG_LLVM_PREFIX := $(shell brew --prefix llvm 2>/dev/null)
ifneq (,$(wildcard $(RSSIG_LLVM_PREFIX)/bin/llvm-cov))
export LLVM_COV ?= $(RSSIG_LLVM_PREFIX)/bin/llvm-cov
export LLVM_PROFDATA ?= $(RSSIG_LLVM_PREFIX)/bin/llvm-profdata
endif
endif

# BUILD-T022: the commands a session types. Every target with a `##` text on
# its rule line is listed by `make help`, `help` and `quick` first
# (tests/repository/cycle.rs, `every_listed_target_has_a_help_line`).
.PHONY: help
help: ## List the targets, with what each does
	@awk -F ':.*## ' '/^[a-z][a-z-]*:.*## / { printf "  %-16s %s\n", $$1, $$2 }' $(HELP_FILE)

# The checks to run after each edit, cheapest first: formatting of all five
# crates, lockfile drift, the repository tests and Clippy. `make lint` does
# every check here but the repository tests, which `cargo test --locked` runs
# (tests/repository/cycle.rs, `quick_runs_only_what_lint_runs_besides_the_repository_tests`).
# Last comes a note, which fails nothing: when the toolchain is older than the
# newest stable, which CI installs, Clippy here may pass what CI's fails
# (BUILD-T060; tests/repository/toolchain.rs).
.PHONY: quick
quick: ## Formatting, lockfile drift, repository tests, Clippy, old toolchain note: after each edit
	$(CARGO) fmt --check
	$(CARGO) fmt --check --manifest-path fuzz/Cargo.toml
	$(CARGO) fmt --check --manifest-path limbo/Cargo.toml
	$(CARGO) fmt --check --manifest-path pkits/Cargo.toml
	$(CARGO) fmt --check --manifest-path references/Cargo.toml
	./fuzz/check.sh
	scripts/lockfile-drift.sh limbo
	scripts/lockfile-drift.sh pkits
	scripts/lockfile-drift.sh references
	$(CARGO) test --locked --test repository
	$(CARGO) clippy --all-targets --locked -- -D warnings
	@CARGO="$(CARGO)" scripts/toolchain-check.sh

# BUILD-T054: before a review of a pull request that adds or changes a
# repository check (docs/testing.md, "Breaking each condition of a check").
# CHECK names one check to break whole, such as tests/repository/names.rs. The
# test reads CHECK from the environment, where make puts it.
.PHONY: break-conditions
break-conditions: ## The conditions of a changed repository check no test fails without
	$(CARGO) test --locked --test repository break_conditions::each_condition_of_a_changed_check_is_taken_out -- --ignored --exact --nocapture

.PHONY: test
test: ## Every test of both packages (`cargo test --locked`)
	$(CARGO) test --locked

.PHONY: format
format: ## Format the root package (`cargo fmt`)
	$(CARGO) fmt

.PHONY: lint
lint: fuzz-lint limbo-lint pkits-lint references-lint ## Formatting, Clippy (release profile, feature sets), lockfile drift, unit tests of the detached crates (most of CI's lint jobs)
	$(MAKE) --no-print-directory lint-workspace
	# The same features in the release profile, without debug assertions
	# (BUILD-T018).
	$(MAKE) --no-print-directory lint-release
	$(MAKE) --no-print-directory lint-decoders
	# Last, the reduced feature sets, the slowest part (BUILD-T016).
	$(MAKE) --no-print-directory lint-features
	$(MAKE) --no-print-directory lint-doc

# CI runs each pass of `lint` as a step of one of its two lint jobs, so a new
# pass is a target of its own and a step there (BUILD-T052; tests/repository/ci.rs,
# `the_lint_jobs_run_every_pass_of_make_lint_once_between_them`).
.PHONY: lint-workspace
lint-workspace: ## Formatting and Clippy of both packages, and of the engine's test-only features (part of lint)
	$(CARGO) fmt --check
	$(CARGO) clippy --all-targets --locked -- -D warnings
	# The engine as the application's tests build it: its test-only features
	# without `chain-harness` (PATH-T028, CRL-T093). Then each test-only
	# feature that enables webpki alone, since each compiles a different part
	# of it (CRL-T093).
	$(CARGO) clippy -p rssig-engine --lib --locked --features revocation-crosscheck,path-differential,crl-differential -- -D warnings
	$(CARGO) clippy -p rssig-engine --lib --locked --features path-differential -- -D warnings
	$(CARGO) clippy -p rssig-engine --lib --locked --features crl-differential -- -D warnings
	$(CARGO) clippy -p rssig-engine --lib --locked --features revocation-crosscheck -- -D warnings

# TEST-T057, TEST-T058: the engine decodes and encodes a name only at listed sites, read from the MIR
# rustc writes, which names inferred and aliased types. The tests compile the
# engine again for each set they read, so they are ignored in `cargo test`
# (tests/repository/name_decoders.rs; tests/repository/cycle.rs,
# `lint_checks_the_compiled_decoders_of_names`, requires the filter to select
# them). `cargo test` builds the binary that holds them with optimised
# dependencies, which cost CI's lint job a minute and which they do not need,
# so `--config` takes that back (BUILD-T051). The cost is local: in a target
# directory `cargo test` also uses, the dependencies are built a second time,
# once after a clean or a lockfile change, and both copies stay on disk.
.PHONY: lint-decoders
lint-decoders: ## Every decoder and encoder of a name in the compiled engine is a listed one (part of lint)
	$(CARGO) test --locked --config 'profile.test.package."*".opt-level=0' --test repository name_decoders:: -- --ignored

# BUILD-T023: the documentation builds without a rustdoc warning (a link that
# resolves to nothing, a public item linking a private one). The first run is
# what a reader of the public API sees, which is where a private link warns;
# the second adds the private items, whose links must resolve too. Both with
# every feature, so the test-only modules are read. Then the private items
# under each reduced feature set of `lint-features`, since a link whose target
# only some features compile resolves with all of them and not with fewer.
# `CARGO_ENCODED_RUSTDOCFLAGS` is unexported: Cargo prefers it to
# `RUSTDOCFLAGS`, so a developer's own would drop `-D warnings`. Not in
# `quick`: it documents the workspace, which takes longer than a check after
# each edit (tests/repository/cycle.rs,
# `lint_checks_the_documentation_without_warnings`).
# BUILD-T028: `cargo doc` reads no test code, so the script runs rustdoc on
# every test target, under every feature and each of the same reduced sets
# (tests/repository/lint_doc.rs).
unexport CARGO_ENCODED_RUSTDOCFLAGS
.PHONY: lint-doc
lint-doc: ## Rustdoc with `-D warnings`: public and private items and test code, every feature set (part of lint)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked --workspace --all-features
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked --workspace --all-features --document-private-items
	@if [ -z "$(LINT_HOST_SETS)" ]; then \
		echo "lint-doc: no host set read from $(LINT_SET_FILE)" >&2; exit 1; \
	fi
	@set -e; for set in $(LINT_ENGINE_SETS); do \
		if [ "$$set" = - ]; then features=; else features=" --features $$set"; fi; \
		echo "lint-doc: rssig-engine --no-default-features$$features"; \
		RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked -p rssig-engine --document-private-items --no-default-features$$features; \
	done; \
	for set in $(LINT_APP_SETS); do \
		echo "lint-doc: rssig --no-default-features --features $$set"; \
		RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked -p rssig --document-private-items --no-default-features --features $$set; \
	done
	CARGO="$(CARGO)" scripts/lint-doc-tests.sh "$(LINT_ENGINE_SETS)" "$(LINT_APP_SETS)"

# BUILD-T016: Clippy on every target, tests included, of each package alone
# under the reduced feature sets CI's `library-features` and
# `verification-features` jobs test, so code only such a build compiles (a
# test helper whose tests need `std`, say) fails on a warning there too. The
# engine's sets are the host sets of scripts/package-features.txt (which a
# repository test holds to those jobs' sets) and `verify`, the default features without the application's; the
# application's are its collaborators one at a time.
# It fails when it reads no host set, so a file that moves or changes shape
# cannot leave it checking `verify` alone
# (tests/repository/release.rs, `lint_features_lints_every_ci_set`).
LINT_SET_FILE ?= scripts/package-features.txt
LINT_HOST_SETS := $(shell sed -n 's/^host[[:space:]][[:space:]]*\([^[:space:]]*\).*/\1/p' '$(LINT_SET_FILE)' 2>/dev/null)
LINT_ENGINE_SETS = $(LINT_HOST_SETS) verify
LINT_APP_SETS = crl-fetch system-roots cli
.PHONY: lint-features
lint-features: ## Clippy on each package under each reduced feature set (part of lint)
	@if [ -z "$(LINT_HOST_SETS)" ]; then \
		echo "lint-features: no host set read from $(LINT_SET_FILE)" >&2; exit 1; \
	fi
	@set -e; for set in $(LINT_ENGINE_SETS); do \
		if [ "$$set" = - ]; then features=; else features=" --features $$set"; fi; \
		echo "lint-features: rssig-engine --no-default-features$$features"; \
		$(CARGO) clippy -p rssig-engine --all-targets --locked --no-default-features$$features -- -D warnings; \
	done; \
	for set in $(LINT_APP_SETS); do \
		echo "lint-features: rssig --no-default-features --features $$set"; \
		$(CARGO) clippy -p rssig --all-targets --locked --no-default-features --features $$set -- -D warnings; \
	done

# BUILD-T018: Clippy in the release profile, which has no debug assertions,
# on the engine's test-only features: code compiled only with debug assertions
# (the revocation cross-check, `all(feature = "revocation-crosscheck",
# debug_assertions)`) leaves what only it uses dead there, and the debug run
# above cannot see that. The sets are each test-only feature alone and the
# combinations the application's dev-dependency (`revocation-crosscheck`,
# `path-differential`, `crl-differential`), `fuzz/` (`retrieval`, `fuzzing`,
# `chain-harness`, `path-differential`, `crl-differential`) and `limbo/` and
# `pkits/` (`chain-harness`, `path-differential`, `crl-differential`,
# `revocation-crosscheck`) use, on the engine's
# library with its default features as the debug runs have them. `limbo/` and
# `pkits/` build their own release profile with debug assertions on
# (CRL-T100), so their sets here are the engine's, not their crates. The last
# run is the workspace's, tests included, as `cargo test --release` builds it.
# (tests/repository/release.rs,
# `lint_release_lints_every_test_only_feature_without_debug_assertions`).
# `--config` sets the release profile's `debug-assertions` off against a
# Cargo configuration file's `[profile.release]` and
# `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS`. It does not beat a package
# override (`[profile.release.package."*"]`, in any configuration file) or
# `RUSTFLAGS=-Cdebug-assertions` in the caller's environment, which CI has
# neither of.
LINT_RELEASE_CONFIG = --config profile.release.debug-assertions=false
LINT_RELEASE_SETS = \
	revocation-crosscheck,path-differential,crl-differential \
	revocation-crosscheck \
	path-differential \
	crl-differential \
	chain-harness \
	fuzzing \
	retrieval,fuzzing,chain-harness,path-differential,crl-differential \
	revocation-crosscheck,path-differential,crl-differential,chain-harness
.PHONY: lint-release
lint-release: ## Clippy in the release profile, without debug assertions (part of lint)
	@set -e; for set in $(LINT_RELEASE_SETS); do \
		echo "lint-release: rssig-engine --release --features $$set"; \
		$(CARGO) clippy --release $(LINT_RELEASE_CONFIG) -p rssig-engine --lib --locked --features $$set -- -D warnings; \
	done
	@echo "lint-release: workspace --release --all-targets"
	$(CARGO) clippy --release $(LINT_RELEASE_CONFIG) --all-targets --locked -- -D warnings

# Both native tests and the JSON specification invoke the CLI library.
.PHONY: coverage
coverage: check-coverage-tools ## Coverage reports under target/coverage (CI)
	$(CARGO) llvm-cov clean --workspace
	RSSIG_SPEC_REPORT="$(CURDIR)/target/coverage/conformance.json" $(CARGO) llvm-cov --locked --workspace --all-targets --no-report
	$(CARGO) llvm-cov report --ignore-filename-regex '(^|/)tests(/|\.rs$$)' --html --output-dir target/coverage
	$(CARGO) llvm-cov report --ignore-filename-regex '(^|/)tests(/|\.rs$$)' --cobertura --output-path target/coverage/cobertura.xml

.PHONY: check-coverage-tools
check-coverage-tools:
	@$(CARGO) llvm-cov --version >/dev/null 2>&1 || { \
		echo "Coverage requires cargo-llvm-cov. Install with:"; \
		echo "  brew install cargo-llvm-cov  # Homebrew"; \
		echo "  cargo install cargo-llvm-cov --version 0.9.1 --locked  # rustup"; \
		exit 1; \
	}

# BUILD-T035: cargo-mutants over the functions the branch changes since it left
# MUTANTS_BASE, beside a review (docs/testing.md, "Mutants of the
# changed functions"). MUTANTS_FILE names whole files to take instead, such as
# engine/src/parse/cab.rs, and MUTANTS_FLAGS more of cargo-mutants' options, such as
# `--shard 0/4`.
MUTANTS_BASE ?= origin/main
MUTANTS_FILE ?=
MUTANTS_FLAGS ?=
.PHONY: mutants
mutants: check-mutants-tools ## The mutants of the functions this branch changes that no test catches (MUTANTS_FILE)
	MUTANTS_BASE='$(MUTANTS_BASE)' MUTANTS_FILE='$(MUTANTS_FILE)' MUTANTS_FLAGS='$(MUTANTS_FLAGS)' $(CARGO) test --locked --test repository mutants::the_mutants_of_each_changed_function_are_tried -- --ignored --exact --nocapture

.PHONY: check-mutants-tools
check-mutants-tools:
	@$(CARGO) mutants --version >/dev/null 2>&1 || { \
		echo "make mutants requires cargo-mutants. Install with:"; \
		echo "  cargo install cargo-mutants --version 27.1.0 --locked"; \
		exit 1; \
	}

# Package both crates as they would be published. `cargo package` builds each
# packaged crate from its own files, so a library source that reaches outside
# its package fails here. Tests are not packaged: they run from the
# repository, where both packages read the shared tests/fixtures.
# The engine is also built from its packaged copy with every feature, the
# test-only ones included, and under each reduced feature set that compiles
# distinct `cfg` code, for the host and for thumbv7em-none-eabi (skipped with
# a message when that target is not installed), so no code any of those sets
# compiles reads a file the crate does not ship (a fixture, say). The sets are
# listed in scripts/package-features.txt; a repository check fails on an
# engine feature it does not place (BUILD-T010).
# PACKAGE_FLAGS takes e.g. --allow-dirty for an uncommitted tree.
PACKAGE_FLAGS ?=
.PHONY: package-check
package-check: ## Build each package from its packaged copy
	CARGO="$(CARGO)" scripts/package-check.sh $(PACKAGE_FLAGS)

# TEST-T031: every case whose verdict this tree moves against VERDICT_BASE.
VERDICT_BASE ?= origin/main
.PHONY: verdict-report
verdict-report: ## Every case whose verdict this branch moves against origin/main (VERDICT_BASE)
	scripts/verdict-report.sh $(VERDICT_BASE)

# BUILD-T033: what a script can check of a branch's commit and pull request.
# PR_CHECK_DESCRIPTION names a file to read as the description, before it is
# sent. See docs/testing.md, "Checks before a push".
.PHONY: pr-check
pr-check: ## The checks of the branch's commit and pull request, before each push (PR_CHECK_DESCRIPTION)
	scripts/pr-check.sh

# Where a milestone stands, computed from milestones/, TODO.md and the open
# pull requests (scripts/status.sh); MILESTONE names one, such as 0.4.0.
.PHONY: status
status: ## Done / total of the open milestone, what holds each open task, and the pull requests in flight
	bash scripts/status.sh $(MILESTONE)

# TEST-T028: the x509-limbo harness, here and in the x509-limbo CI workflow,
# never in `make test` (it needs the network or a downloaded corpus). It
# fails on a panic, an unread case or a disagreement with limbo/triaged.txt. LIMBO_CORPUS takes a local
# limbo.json or x509-limbo checkout; its SHA-256 must still be the pinned one
# (limbo/run.sh). The report goes to target/limbo. See docs/testing.md.
LIMBO_CORPUS ?=
.PHONY: limbo
limbo: ## The x509-limbo harness (downloads its corpus)
	$(CARGO) test --locked --manifest-path limbo/Cargo.toml
	CARGO="$(CARGO)" limbo/run.sh $(if $(LIMBO_CORPUS),"$(LIMBO_CORPUS)")

# The detached limbo/ crate: lockfile drift from the root, rustfmt and Clippy,
# which compile it against the engine's test-only `chain-harness` API, and its
# unit tests, which need no corpus.
.PHONY: limbo-lint
limbo-lint: ## Lockfile drift, rustfmt, Clippy and unit tests of limbo/ (part of lint)
	scripts/lockfile-drift.sh limbo
	$(CARGO) fmt --check --manifest-path limbo/Cargo.toml
	$(CARGO) clippy --manifest-path limbo/Cargo.toml --all-targets --locked -- -D warnings
	$(CARGO) test --locked --manifest-path limbo/Cargo.toml

# PATH-T038: the NIST PKITS harness, here and in the NIST PKITS CI workflow,
# never in `make test` (it needs the network or a downloaded corpus). It fails on a difference between
# rssig's two path builders, a panic, an unread test, a search the path
# differential did not compare, or a disagreement with pkits/triaged.txt.
# PKITS_CORPUS takes a directory holding certs/ and crls/, or PKITS_data.zip;
# every file must still have the SHA-256 pkits/corpus.sha256 pins. The report
# goes to target/pkits. See docs/testing.md.
PKITS_CORPUS ?=
.PHONY: pkits
pkits: ## The NIST PKITS harness (downloads its corpus)
	$(CARGO) test --locked --manifest-path pkits/Cargo.toml
	CARGO="$(CARGO)" pkits/run.sh $(if $(PKITS_CORPUS),"$(PKITS_CORPUS)")

# The detached pkits/ crate: lockfile drift from the root, rustfmt and Clippy,
# which compile it against the engine's test-only `chain-harness` API, and its
# unit tests, which need no corpus and no network.
.PHONY: pkits-lint
pkits-lint: ## Lockfile drift, rustfmt, Clippy and unit tests of pkits/ (part of lint)
	scripts/lockfile-drift.sh pkits
	$(CARGO) fmt --check --manifest-path pkits/Cargo.toml
	$(CARGO) clippy --manifest-path pkits/Cargo.toml --all-targets --locked -- -D warnings
	$(CARGO) test --locked --manifest-path pkits/Cargo.toml

# TEST-T084: OpenSSL and Bouncy Castle on what the cases hold, by hand only,
# never in `make test` (it needs git, a C compiler, make, perl and a JDK, and
# the network without the clones). It fails on a difference from
# references/differences.txt. The builds and the report go to
# target/references. See docs/testing.md.
.PHONY: references
references: ## OpenSSL and Bouncy Castle on the cases (builds both)
	$(CARGO) test --locked --manifest-path references/Cargo.toml
	CARGO="$(CARGO)" references/run.sh

# The detached references/ crate: lockfile drift from the root, rustfmt,
# Clippy, and its unit tests, which read the committed list and need neither
# reference, no JDK and no network.
.PHONY: references-lint
references-lint: ## Lockfile drift, rustfmt, Clippy and unit tests of references/ (part of lint)
	scripts/lockfile-drift.sh references
	$(CARGO) fmt --check --manifest-path references/Cargo.toml
	$(CARGO) clippy --manifest-path references/Cargo.toml --all-targets --locked -- -D warnings
	$(CARGO) test --locked --manifest-path references/Cargo.toml

.PHONY: build
build: ## Build the binary
	@$(CARGO) build --locked

# Fuzzing is optional and separate from `make test`: it needs rustup, a nightly
# toolchain and cargo-fuzz. See docs/fuzzing.md. fuzz/targets.txt is the single
# target list; CI runs these same targets.
# From the end of the loading of a target's corpus.
FUZZ_SECONDS ?= 30
# Targets at a time. Each may take a core and the memory FUZZ_FLAGS allows.
FUZZ_JOBS ?= 1
# Seconds of the clock an input may take before it is a finding.
FUZZ_TIMEOUT ?= 10
FUZZ_FLAGS ?= -max_len=131072 -timeout=$(FUZZ_TIMEOUT) -rss_limit_mb=2048
# `rustup run` works whichever cargo is first on PATH, including Homebrew's.
FUZZ_CARGO ?= rustup run nightly cargo
# Name the host target: a prebuilt (musl) cargo-fuzz otherwise defaults to a
# musl target, which the address sanitizer cannot use.
FUZZ_HOST ?= $(shell rustup run nightly rustc -vV 2>/dev/null | sed -n 's/^host: //p')
FUZZ_TARGETS ?= $(shell sed -e 's/\#.*//' -e '/^[[:space:]]*$$/d' fuzz/targets.txt | cut -d' ' -f1)

.PHONY: fuzz-check
fuzz-check:
	./fuzz/check.sh

.PHONY: fuzz-lint
fuzz-lint: fuzz-check ## Target list, lockfile drift, rustfmt and Clippy of fuzz/ (part of lint)
	$(CARGO) fmt --check --manifest-path fuzz/Cargo.toml
	$(CARGO) clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings

.PHONY: fuzz-seed
fuzz-seed:
	./fuzz/seed-corpus.sh

# Run every target even after a failure, then report all that failed.
.PHONY: fuzz
fuzz: check-fuzz-tools fuzz-seed fuzz-build ## Fuzz every target for FUZZ_SECONDS, FUZZ_JOBS at a time (needs nightly; CI)
	@printf '%s\n' $(FUZZ_TARGETS) | ./fuzz/each-target.sh $(FUZZ_JOBS) $(FUZZ_SECONDS) \
		$(FUZZ_CARGO) fuzz run --target $(FUZZ_HOST) {} -- $(FUZZ_FLAGS)

# Shrink each local corpus to the inputs that still add coverage.
.PHONY: fuzz-cmin
fuzz-cmin: check-fuzz-tools fuzz-purge fuzz-build ## Shrink each local fuzz corpus to the inputs that still add coverage
	@printf '%s\n' $(FUZZ_TARGETS) | ./fuzz/each-target.sh $(FUZZ_JOBS) 0 \
		$(FUZZ_CARGO) fuzz cmin --target $(FUZZ_HOST) {} -- $(FUZZ_FLAGS)

.PHONY: fuzz-purge
fuzz-purge:
	./fuzz/seed-corpus.sh purge

# Built first, so that no target is fuzzed beside a compiler. One that does not
# build fails again, by name, when its turn comes.
.PHONY: fuzz-build
fuzz-build: check-fuzz-tools
	@for target in $(FUZZ_TARGETS); do \
		$(FUZZ_CARGO) fuzz build --target $(FUZZ_HOST) $$target || true; \
	done

.PHONY: check-fuzz-tools
check-fuzz-tools:
	@$(FUZZ_CARGO) fuzz --version >/dev/null 2>&1 || { \
		echo "Fuzzing requires rustup, a nightly toolchain and cargo-fuzz. Install with:"; \
		echo "  rustup toolchain install nightly --profile minimal"; \
		echo "  cargo install cargo-fuzz --version 0.13.2 --locked"; \
		exit 1; \
	}
