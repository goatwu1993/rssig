#!/bin/sh
# BUILD-T060: says when the toolchain `make quick` ran is older than the newest
# stable, which CI installs on each run for every job but `msrv` and the fuzz
# job, or when it cannot tell (docs/testing.md, "Development cycle"). A note on
# stderr and nothing more: it installs and updates nothing and always exits 0.
#
# Usage: scripts/toolchain-check.sh
# CARGO is the Cargo command (`cargo`), RUSTUP the rustup one (`rustup`).
set -u

version='\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)'

skip() {
    echo "toolchain: not compared with the stable CI installs ($1): CI's Clippy may fail what this one passes." >&2
    exit 0
}

# CARGO may hold several words. A nightly's or a beta's suffix is kept.
mine=$(${CARGO:-cargo} --version 2>/dev/null |
    sed -n 's/^cargo \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*[^ ]*\).*/\1/p')
[ -n "$mine" ] || skip '`cargo --version` gives no version'

# The Clippy that Cargo runs may be another install's, since Cargo looks in
# `$CARGO_HOME/bin` before `PATH`. Its 0.1.N is Rust 1.N's.
lints=$(${CARGO:-cargo} clippy --version 2>/dev/null |
    sed -n 's/^clippy 0\.1\.\([0-9][0-9]*\).*/\1/p')
[ -n "$lints" ] || skip '`cargo clippy --version` gives no version'

# rustup asks the release server. Its own limits, ten seconds a download and
# no retry unless the caller set others, keep a silent network from holding
# `make quick`; macOS has no `timeout`. It colours nothing, whatever the caller
# set, since a colour would hide where the stable line starts. The last version
# of that line is the newest, whether or not an update is available. The exit
# status is not read: 100 says that there is an update.
stable=$(RUSTUP_DOWNLOAD_TIMEOUT="${RUSTUP_DOWNLOAD_TIMEOUT:-10}" \
    RUSTUP_MAX_RETRIES="${RUSTUP_MAX_RETRIES:-0}" \
    RUSTUP_TERM_COLOR=never \
    ${RUSTUP:-rustup} check 2>/dev/null |
    sed -n "/^stable-/s/.*[^0-9.]$version.*/\1/p" | head -n 1)
[ -n "$stable" ] || skip '`rustup check` names no stable'

# Compared as numbers, part by part: 1.97.0 is before 1.101.0. With the same
# numbers, what has a suffix is a nightly or a beta, built before the release.
base=${mine%%-*}
first=$(printf '%s\n%s\n' "$base" "$stable" | sort -t. -k1,1n -k2,2n -k3,3n | head -n 1)
minor=${stable#*.}
minor=${minor%%.*}
old=
if [ "$mine" != "$stable" ] && [ "$first" = "$base" ]; then
    old="Rust $mine"
elif [ "$lints" -lt "$minor" ]; then
    old="Clippy of Rust 1.$lints"
fi
if [ -n "$old" ]; then
    echo "toolchain: $old is older than stable $stable, which CI's Lint job installs: what passes here may fail in CI." >&2
    # Not `rustup run`, which leaves another install's Cargo and Clippy first.
    echo 'toolchain: run `rustup update stable`; where this note stays, run `RUSTUP_TOOLCHAIN=stable make quick` with `~/.cargo/bin` first in `PATH`.' >&2
fi
exit 0
