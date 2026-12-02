#!/bin/sh
# TEST-T028: run the x509-limbo corpus through rssig and plain webpki.
#
#   limbo/run.sh [<limbo.json or an x509-limbo checkout>]
#
# Without an argument the corpus is downloaded at the pinned commit (or
# reused from an earlier download). Either way its SHA-256 must be the pinned
# one; LIMBO_SHA256 names another on purpose (a newer corpus), and
# LIMBO_COMMIT the commit to download. The report goes to LIMBO_OUT
# (default target/limbo): summary.md and results.jsonl. Never committed.
# Relative paths are taken from the directory it is run in; CARGO names the
# cargo to build with. The run is compared with LIMBO_TRIAGED (default
# limbo/triaged.txt; set it empty to skip): any disagreement fails it.
set -eu
# A relative corpus or output path is the caller's, so make both absolute
# before moving to the repository root.
absolute() {
    case $1 in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s\n' "$PWD/$1" ;;
    esac
}
source=${1:-}
[ -z "$source" ] || source=$(absolute "$source")
[ -z "${LIMBO_OUT:-}" ] || LIMBO_OUT=$(absolute "$LIMBO_OUT")
if [ -z "${LIMBO_TRIAGED+set}" ]; then
    LIMBO_TRIAGED=limbo/triaged.txt
elif [ -n "$LIMBO_TRIAGED" ]; then
    LIMBO_TRIAGED=$(absolute "$LIMBO_TRIAGED")
fi
CARGO=${CARGO:-cargo}
cd "$(dirname "$0")/.."

# C2SP/x509-limbo main on 2026-11-17, the corpus of the 2026-12-02 triage.
LIMBO_COMMIT=${LIMBO_COMMIT:-b12423782a88abead01141fa6582254e3eb49e74}
LIMBO_SHA256=${LIMBO_SHA256:-56799cefd65fc9e0bdb9cb0f97fce6734533b45df3de4fc17fdc7b7b79654fca}
LIMBO_OUT=${LIMBO_OUT:-target/limbo}
mkdir -p "$LIMBO_OUT"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

if [ -z "$source" ]; then
    corpus=$LIMBO_OUT/limbo-$LIMBO_COMMIT.json
    if [ ! -f "$corpus" ] || [ "$(sha256 "$corpus")" != "$LIMBO_SHA256" ]; then
        url=https://raw.githubusercontent.com/C2SP/x509-limbo/$LIMBO_COMMIT/limbo.json
        echo "fetching $url" >&2
        curl --fail --silent --show-error --location --retry 3 -o "$corpus.part" "$url"
        # Only a download with the pinned digest takes the corpus's name, so
        # a bad one is never reused or cached.
        if [ "$(sha256 "$corpus.part")" != "$LIMBO_SHA256" ]; then
            echo "limbo: $url has SHA-256 $(sha256 "$corpus.part"), expected $LIMBO_SHA256" >&2
            rm -f "$corpus.part"
            exit 2
        fi
        mv "$corpus.part" "$corpus"
    fi
    label="C2SP/x509-limbo@$LIMBO_COMMIT limbo.json"
elif [ -d "$source" ]; then
    corpus=$source/limbo.json
    label="$corpus"
else
    corpus=$source
    label="$corpus"
fi
[ -f "$corpus" ] || { echo "limbo: no corpus at $corpus" >&2; exit 2; }
digest=$(sha256 "$corpus")
if [ "$digest" != "$LIMBO_SHA256" ]; then
    echo "limbo: $corpus has SHA-256 $digest, expected $LIMBO_SHA256" >&2
    echo "Set LIMBO_SHA256 to run another corpus revision on purpose." >&2
    exit 2
fi

# `cargo run` runs the binary it just built, wherever the target directory is.
set -- "$corpus" "$LIMBO_OUT" --label "$label (sha256 $digest)"
[ -z "$LIMBO_TRIAGED" ] || set -- "$@" --triaged "$LIMBO_TRIAGED"
$CARGO run --release --locked --manifest-path limbo/Cargo.toml -- "$@"
