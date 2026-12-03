#!/bin/sh
# PATH-T038: run NIST PKITS through rssig's own path builder, webpki and
# rssig's trust step.
#
#   pkits/run.sh [<directory holding certs/ and crls/, or PKITS_data.zip>]
#
# Without an argument the test data is downloaded, file by file, from the
# copy of NIST's PKITS_data.zip 1.0.1 that pyca/cryptography vendors, at the
# pinned commit (or reused from an earlier download). Either way every file
# must have the SHA-256 pkits/corpus.sha256 pins for it: a download, a
# directory or NIST's own archive is never trusted without that check.
# PKITS_COMMIT names the commit to download. The report goes to PKITS_OUT
# (default target/pkits): summary.md and results.jsonl. Never committed.
# Relative paths are taken from the directory it is run in; CARGO names the
# cargo to build with. The run is compared with PKITS_TRIAGED (default
# pkits/triaged.txt; set it empty to skip): any disagreement fails it.
set -eu
# A relative corpus or output path is the caller's, so make each absolute
# before moving to the repository root.
absolute() {
    case $1 in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s\n' "$PWD/$1" ;;
    esac
}
source=${1:-}
[ -z "$source" ] || source=$(absolute "$source")
[ -z "${PKITS_OUT:-}" ] || PKITS_OUT=$(absolute "$PKITS_OUT")
if [ -z "${PKITS_TRIAGED+set}" ]; then
    PKITS_TRIAGED=pkits/triaged.txt
elif [ -n "$PKITS_TRIAGED" ]; then
    PKITS_TRIAGED=$(absolute "$PKITS_TRIAGED")
fi
CARGO=${CARGO:-cargo}
cd "$(dirname "$0")/.."
root=$PWD

# pyca/cryptography main on 2026-12-03. Its PKITS_data/certs and
# PKITS_data/crls are, file for file, those of google/boringssl
# 20687c7c50164d5c6fb73e451ef7bfba7c77eec8 pki/testdata/nist-pkits, which
# records them as PKITS_data.zip 1.0.1 fetched from NIST on 2011-04-14.
PKITS_COMMIT=${PKITS_COMMIT:-aaa284de8f1aba0dc35a2ba6e1807946b0e41413}
PKITS_OUT=${PKITS_OUT:-target/pkits}
PKITS_OUT=$(absolute "$PKITS_OUT")
digests=$root/pkits/corpus.sha256
mkdir -p "$PKITS_OUT"

# Whether every pinned file is in directory $1 with its pinned digest.
# Nothing is printed: the caller says what failed.
verified() {
    [ -d "$1/certs" ] && [ -d "$1/crls" ] || return 1
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$1" && sha256sum --check --quiet --strict "$digests") >/dev/null 2>&1
    else
        (cd "$1" && shasum -a 256 --check --quiet --strict "$digests") >/dev/null 2>&1
    fi
}

# Why directory $1 is not verified, on stderr: the first files that are
# missing or differ, or the checker's own error.
explain() {
    if [ ! -d "$1/certs" ] || [ ! -d "$1/crls" ]; then
        echo "pkits: $1 has no certs/ or no crls/ directory" >&2
    elif command -v sha256sum >/dev/null 2>&1; then
        (cd "$1" && sha256sum --check --quiet --strict "$digests" 2>&1 | head -n 10) >&2 || true
    else
        (cd "$1" && shasum -a 256 --check --quiet --strict "$digests" 2>&1 | head -n 10) >&2 || true
    fi
}

if [ -z "$source" ]; then
    corpus=$PKITS_OUT/corpus-$PKITS_COMMIT
    if ! verified "$corpus"; then
        base=https://raw.githubusercontent.com/pyca/cryptography/$PKITS_COMMIT/vectors/cryptography_vectors/x509/PKITS_data
        echo "fetching $(wc -l < "$digests" | tr -d ' ') files from $base" >&2
        part=$corpus.part
        rm -rf "$part"
        mkdir -p "$part/certs" "$part/crls"
        # One request per pinned file; the file names are the list's own,
        # letters and digits (a test of the pkits crate checks that).
        awk -v base="$base" -v part="$part" \
            '{ printf "url = \"%s/%s\"\noutput = \"%s/%s\"\n", base, $2, part, $2 }' \
            "$digests" > "$part.curl"
        # A failed transfer is reported by the digest check below, which
        # names the files that are missing.
        curl --fail --silent --show-error --location --retry 3 \
            --parallel --parallel-max 8 --config "$part.curl" || true
        rm -f "$part.curl"
        # Only a download with every pinned digest takes the corpus's name,
        # so a bad one is never reused or cached.
        if ! verified "$part"; then
            echo "pkits: the download from $base does not have the digests of pkits/corpus.sha256" >&2
            explain "$part"
            rm -rf "$part"
            exit 2
        fi
        rm -rf "$corpus"
        mv "$part" "$corpus"
    fi
    label="pyca/cryptography@$PKITS_COMMIT PKITS_data"
elif [ -d "$source" ]; then
    corpus=$source
    label="$corpus"
else
    [ -f "$source" ] || { echo "pkits: no corpus at $source" >&2; exit 2; }
    # An archive, as NIST publishes it: unpacked beside the report.
    corpus=$PKITS_OUT/corpus-archive
    rm -rf "$corpus"
    mkdir -p "$corpus"
    # unzip's own status is not the verdict (it is 1 for a mere warning):
    # the digest check below is, and it names what is missing.
    unzip -q "$source" -d "$corpus" || true
    # The archive may hold certs/ and crls/ in one directory of its own.
    if [ ! -d "$corpus/certs" ]; then
        for inner in "$corpus"/*/; do
            if [ -d "${inner}certs" ] && [ -d "${inner}crls" ]; then
                corpus=${inner%/}
                break
            fi
        done
    fi
    label="$source"
fi
if ! verified "$corpus"; then
    echo "pkits: $corpus does not hold certs/ and crls/ with the digests of pkits/corpus.sha256" >&2
    explain "$corpus"
    exit 2
fi

# `cargo run` runs the binary it just built, wherever the target directory is.
set -- "$corpus" "$PKITS_OUT" --label "$label (every file has the SHA-256 of pkits/corpus.sha256)"
[ -z "$PKITS_TRIAGED" ] || set -- "$@" --triaged "$PKITS_TRIAGED"
$CARGO run --release --locked --manifest-path pkits/Cargo.toml -- "$@"
