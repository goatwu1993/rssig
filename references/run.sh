#!/bin/sh
# TEST-T084: run OpenSSL and Bouncy Castle on what the cases of
# tests/cases.json hold, and compare where they differ from rssig with
# references/differences.txt. Needs git, a C compiler, make, perl and a JDK.
#
#   references/run.sh
#
# Each reference is built from its clone in the repository root
# (docs/decisions.md, "Reference sources"), or without one from the pinned
# commit, fetched into target/references. A clone at another commit, or with a
# change, is refused. Nothing is written in a clone: the builds, kept for the
# next run, the answers and summary.md go to target/references. CARGO names the
# cargo to build with. Exit 1: the run and the list disagree; 2: the harness
# failed. See docs/testing.md, "Reference harness".
set -eu
cd "$(dirname "$0")/.."
root=$PWD
out=$root/target/references
CARGO=${CARGO:-cargo}
OPENSSL_COMMIT=3a3f13563825c34b0cc0c78694adcadd890a2875
BC_COMMIT=e03fee0be581de293c0589a13d42301bfa509941
jobs=$(getconf _NPROCESSORS_ONLN)
mkdir -p "$out"

fail() {
    echo "references: $1" >&2
    exit 2
}

# Set `source` to a tree of $1 (a clone's name) at commit $3, fetched from $2
# when the repository root has no clone.
source_of() {
    source=$root/$1
    if [ ! -d "$source" ]; then
        source=$out/$1-$3
        if [ ! -d "$source" ]; then
            echo "fetching $1 $3 from $2" >&2
            rm -rf "$source.part"
            git init -q "$source.part"
            # Without a repository's own agent instructions.
            git -C "$source.part" sparse-checkout set --no-cone \
                '/*' '!CLAUDE.md' '!AGENTS.md' '!.claude/'
            git -C "$source.part" fetch -q --depth 1 "$2" "$3" || fail "could not fetch $1"
            git -C "$source.part" checkout -q FETCH_HEAD || fail "could not check $1 out"
            mv "$source.part" "$source"
        fi
    fi
    # Asked of the tree itself: in a directory that is none, git would answer
    # for rssig's.
    [ "$(git -C "$source" rev-parse --show-toplevel)" = "$(cd "$source" && pwd -P)" ] \
        || fail "$source is no clone"
    head=$(git -C "$source" rev-parse HEAD)
    [ "$head" = "$3" ] || fail "$source is at $head, not at $3"
    [ -z "$(git --no-optional-locks -C "$source" status --porcelain)" ] || fail "$source has changes"
    echo "$1 $head"
}

source_of openssl https://github.com/openssl/openssl "$OPENSSL_COMMIT"
openssl=$out/build-openssl-$OPENSSL_COMMIT
if [ ! -f "$openssl/built" ]; then
    echo "building OpenSSL, about two minutes" >&2
    rm -rf "$openssl"
    mkdir "$openssl"
    (cd "$openssl" && "$source/Configure" no-shared no-tests no-docs no-module no-asm \
        && make -j"$jobs" build_programs) > "$openssl.log" 2>&1 \
        || fail "OpenSSL does not build: $openssl.log"
    touch "$openssl/built"
fi
"${CC:-cc}" -Wall -Wextra -O2 -I"$openssl/include" -I"$source/include" \
    references/openssl.c "$openssl/libcrypto.a" -ldl -pthread -o "$out/openssl-driver" \
    || fail "references/openssl.c does not build"

source_of bc-java https://github.com/bcgit/bc-java "$BC_COMMIT"
bc=$out/build-bc-java-$BC_COMMIT
if [ ! -f "$bc/built" ]; then
    echo "building Bouncy Castle" >&2
    rm -rf "$bc"
    mkdir "$bc"
    for part in core util prov pkix; do
        find "$source/$part/src/main/java" -name '*.java' ! -name package-info.java
    done | sed 's/.*/"&"/' > "$bc.sources"
    javac -nowarn -encoding UTF-8 -d "$bc" "@$bc.sources" > "$bc.log" 2>&1 \
        || fail "Bouncy Castle does not build: $bc.log"
    touch "$bc/built"
fi
rm -rf "$out/driver"
mkdir "$out/driver"
javac -nowarn -cp "$bc" -d "$out/driver" references/BouncyCastle.java \
    || fail "references/BouncyCastle.java does not build"

# An answer or a part of an earlier run is never read as this one's.
rm -rf "$out/run"
mkdir "$out/run"
harness() {
    "$CARGO" run --quiet --release --locked --manifest-path references/Cargo.toml -- "$@"
}
harness extract "$out/run"

# A driver that cannot read a file of a part must stop, never call it a
# refusal: it is asked once without the CRLs of parts that need them.
broken=$out/broken
rm -rf "$broken"
mkdir "$broken"
cp -r "$out/run/blobs" "$broken/blobs"
awk -F'\t' '$8 != "" && $12 == 1 && n++ < 40' "$out/run/jobs.tsv" > "$broken/jobs.tsv"
[ -s "$broken/jobs.tsv" ] || fail "no part needs a CRL"
cut -f 8 "$broken/jobs.tsv" | tr ',' '\n' | sort -u | while read -r crl; do
    rm "$broken/blobs/$crl"
done
if "$out/openssl-driver" "$broken" > /dev/null 2>&1; then
    fail "the OpenSSL driver answers without a file it needs"
fi
if java -cp "$bc:$out/driver" BouncyCastle "$broken" > /dev/null 2>&1; then
    fail "the Bouncy Castle driver answers without a file it needs"
fi
rm -rf "$broken"

"$out/openssl-driver" "$out/run" > "$out/run/openssl.tsv" &
openssl_driver=$!
bouncy_castle=0
java -cp "$bc:$out/driver" BouncyCastle "$out/run" > "$out/run/bouncycastle.tsv" \
    || bouncy_castle=$?
wait "$openssl_driver" || fail "the OpenSSL driver failed"
[ "$bouncy_castle" = 0 ] || fail "the Bouncy Castle driver failed"
harness compare "$out/run" references/differences.txt
